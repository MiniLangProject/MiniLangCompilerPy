"""Shared MiniLang runtime binding, native module descriptors and GC roots.

Descriptor v1 is twelve qwords. Binding validates every required input before
publishing any pointer or running initialization. Ordinary C entry uses the
same machine code with address slots pointing at its private runtime.
"""
from __future__ import annotations

from .tools import enc_int, enc_void

MAGIC = 0x4D4C4E41544956
VERSION = 1
DESCRIPTOR = "ml_native_descriptor"
ATTACHED = "ml_native_attached_host"
ROOTS_HEAD = "ml_native_roots_head"
LOOKUP_LABEL = "ml_native_lookup_symbol"
BIND_LABEL = "ml_native_bind_descriptor"
INIT_LABEL = "ml_native_initialize"
DYNAMIC_TYPE_FIRST = 0x40000000
DYNAMIC_TYPE_LIMIT = 0x60000000
DYNAMIC_HEAD = "ml_native_dynamic_head"
DYNAMIC_RECORD = "ml_native_dynamic_record"
DYNAMIC_LOOKUP = "ml_native_lookup_dynamic"

_CONCURRENT_HELPERS = frozenset(('fn_gc_coalesce_end', 'fn_gc_concurrent_cycle', 'fn_gc_concurrent_request', 'fn_gc_concurrent_worker', 'fn_gc_frame_gate', 'fn_gc_free_flatten', 'fn_gc_free_index_update', 'fn_gc_free_merge', 'fn_gc_free_push', 'fn_gc_free_stats', 'fn_gc_free_take', 'fn_gc_reuse_end', 'fn_gc_reuse_publish', 'fn_gc_reuse_snapshot', 'fn_gc_satb_pop', 'fn_gc_satb_record', 'fn_gc_stage_flush', 'fn_gc_stage_push'))

_DATA_NAMES = frozenset((
    'thread_contexts_head', 'main_thread_context', 'managed_thread_count',
    'sync_monitor', 'ml_argc', 'ml_argvw', 'linux_initial_rsp', 'obj_empty_bytes',
    'bytesRead', 'bytesWritten', 'printSrcPtr', 'printSrcLen', 'intbuf', 'intbuf_end',
    'floatbuf', 'widebuf', 'widebuf1', 'widebuf2', 'widebuf3', 'inbuf', ROOTS_HEAD))


def config_bits(cg):
    """Encode concurrent-GC and lock-profile options for descriptor compatibility."""
    return int(bool(cg.heap_config.get('gc_concurrent'))) | (int(bool(cg.heap_config.get('gc_lock_profile'))) << 1)


def _slot(key):
    return 'ml_native_slot_' + key.encode('utf-8').hex()


def _private(name):
    return str(name).startswith('__ml_lib_') or str(name).startswith('__ml_native_semantic_')


def _ensure_data(cg, label, value=0):
    if label not in cg.data.labels:
        cg.data.pad_align(8)
        cg.data.add_u64(label, value)


def prepare_host(cg):
    """Enable host binding, shared roots and the complete supported runtime ABI."""
    cg.native_host_mode = True
    cg.native_threads_possible = True
    _ensure_data(cg, ROOTS_HEAD)
    # A replacement module can use a previously unused helper without changing
    # its public function/type API. Publish the entire supported runtime ABI.
    cg.used_helpers.update(runtime_helpers(cg))
    return cg


def dynamic_dispatch(cg):
    """Report whether this executable imports the managed plugin loader."""
    return (not cg.heap_config.get('library_mode') and bool(cg.native_imports)
            and 'std.reflect.shared.SharedLibrary.init' in cg.user_functions)


def emit_dynamic_lookup(cg, key, type_register):
    """Look up a managed bridge for a relocated type ID in a late module."""
    key_label = 'ml_native_key_' + key.encode('utf-8').hex()
    if key_label not in cg.rdata.labels:
        cg.rdata.add_bytes(key_label, key.encode('utf-8') + b'\0')
    cg.asm.mov_r64_r64('rcx', type_register)
    cg.asm.lea_r64_rip('rdx', key_label)
    cg.asm.call(DYNAMIC_LOOKUP)


def symbol_records(cg):
    """Return [key, local-label-or-integer, is-integer] descriptor records."""
    records = {}
    for label in sorted(set(cg.data.labels) | set(cg.bss.labels)):
        if label.startswith('gc_tmp') and label[6:] in tuple(str(i) for i in range(8)):
            continue
        if label.startswith(('gc_', 'heap_', 'cpu_', 'dbg_loc_')) or label in _DATA_NAMES:
            records['d:' + label] = ['d:' + label, label, False]
    for label in RUNTIME_HELPERS:
        if label in cg.asm.labels:
            records['r:' + label] = ['r:' + label, label, False]
    for name, fn in cg.user_functions.items():
        if not _private(name) and not getattr(fn, '_ml_native_key', None):
            label = 'fn_user_' + name
            if label in cg.asm.labels:
                records['f:' + name] = ['f:' + name, label, False]
    root = getattr(cg, '_scope_stack', [{}])[0]
    for name, binding in root.items():
        label = getattr(binding, 'label', None)
        if not _private(name) and getattr(binding, 'kind', '') == 'global' and label in cg.data.labels:
            records['g:' + name] = ['g:' + name, label, False]
    for kind, values in (('struct', cg.struct_id), ('enum', cg.enum_id)):
        for name, value in values.items():
            records['t:' + kind + ':' + name] = ['t:' + kind + ':' + name, int(value), True]
    for name, label in getattr(cg, 'struct_static_obj_labels', {}).items():
        records['o:struct:' + name] = ['o:struct:' + name, label, False]
    for key, request in getattr(cg, 'native_semantic_requests', {}).items():
        records['s:' + key] = ['s:' + key, request[0], False]
    config = getattr(cg, 'native_module_config', None) or {}
    files = config.get('canonical_file_map', {})
    for filename, status in getattr(cg, '_module_init_status_labels', {}).items():
        canonical = files.get(filename)
        if canonical is None:
            continue
        for suffix, label in (('status', status), ('done', status.replace('modinit_status_', 'modinit_done_'))):
            records['i:' + canonical + ':' + suffix] = ['i:' + canonical + ':' + suffix, label, False]
    return [records[key] for key in sorted(records)]


def prepare_module(cg, config, probe=None):
    """Configure indirection before emitting the final module's machine code."""
    cg.native_module_config = dict(config)
    cg.native_module_mode = True
    cg.native_threads_possible = True
    _ensure_data(cg, ROOTS_HEAD)
    _ensure_data(cg, ATTACHED)
    if probe is None:
        return cg
    # The canonical source IDs belong to this build, not to absolute paths in
    # a probe or to the paths chosen on the consuming machine.
    merged = dict(config)
    inherited = getattr(probe, 'native_module_config', None) or {}
    merged['canonical_file_map'] = {
        **inherited.get('canonical_file_map', {}), **config.get('canonical_file_map', {})}
    probe.native_module_config = merged
    cg.native_module_config = merged
    records = symbol_records(probe)
    # Imported callable stubs are inputs as well: when a library is itself
    # attached, its dependency calls use the enclosing host's already-bound
    # stubs instead of an uninitialized private dependency table.
    existing = {item[0] for item in records}
    for name in probe.user_functions:
        key, label = 'f:' + name, 'fn_user_' + name
        if not _private(name) and key not in existing and label in probe.asm.labels:
            records.append([key, label, False])
    cg.native_data_symbols = [item for item in records if item[0][0] in 'dgoi']
    cg.native_call_symbols = [item for item in records if item[0][0] in 'rfs']
    cg.asm.shared_data_slots.update({label: _slot(key) for key, label, _ in cg.native_data_symbols})
    cg.asm.shared_call_slots.update({label: _slot(key) for key, label, _ in cg.native_call_symbols})
    return cg


def _add_table(cg, label, records):
    cg.data.pad_align(8)
    start = len(cg.data.data)
    cg.data.add_bytes(label, b'\0' * (16 * (len(records) + 1)))
    for index, (key, value, numeric) in enumerate(records):
        key_label = 'ml_native_key_' + key.encode('utf-8').hex()
        if key_label not in cg.rdata.labels:
            cg.rdata.add_bytes(key_label, key.encode('utf-8') + b'\0')
        offset = start + index * 16
        cg.data.add_abs64_patch(offset, key_label)
        if numeric:
            cg.data.data[offset + 8:offset + 16] = int(value).to_bytes(8, 'little')
        else:
            cg.data.add_abs64_patch(offset + 8, value)
    return label


def emit_symbol_table(cg, label, records=None):
    """Emit a terminated key/value symbol table and return its data label."""
    return _add_table(cg, label, symbol_records(cg) if records is None else records)


def finalize_module(cg):
    """Materialize default-local slots, immutable-pointer thunks and descriptor."""
    config = cg.native_module_config
    inputs = []
    # Rewrite pre-existing absolute callable pointers only. GOT defaults and
    # descriptor outputs must continue to identify the original local bodies.
    redirected = {}
    for section in (cg.rdata, cg.data):
        patches = []
        for position, target, kind in section.patches:
            slot = cg.asm.shared_call_slots.get(target)
            if slot is not None:
                thunk = 'ml_native_thunk_' + target.encode('utf-8').hex()
                redirected[thunk] = slot
                target = thunk
            patches.append((position, target, kind))
        section.patches = patches
    for thunk, slot in sorted(redirected.items()):
        cg.asm.mark(thunk)
        cg.asm._emit_rip_indirect(b'\xff\x25', slot)
    for key, label, _ in cg.native_data_symbols + cg.native_call_symbols:
        slot = _slot(key)
        _ensure_data(cg, slot)
        cg.data.add_abs64_patch(cg.data.labels[slot], label)
        inputs.append([key, slot, False])
    for label, (kind, name, local_id) in sorted(cg.native_type_slots.items()):
        _ensure_data(cg, label, local_id)
        inputs.append(['t:' + kind + ':' + name, label, False])
    inputs.sort(key=lambda item: item[0])
    _add_table(cg, 'ml_native_inputs', inputs)
    outputs = symbol_records(cg)
    if cg.native_type_slots:
        cg.data.pad_align(8)
        offset = len(cg.data.data)
        cg.data.add_bytes(DYNAMIC_RECORD, bytes(32))
        cg.data.add_abs64_patch(offset + 24, 'ml_native_outputs')
        outputs.append(['x:dispatch', DYNAMIC_RECORD, False])
    for label, (kind, name, _) in sorted(cg.native_type_slots.items()):
        key = 'v:' + kind + ':' + name
        outputs.append([key, label, False])
    _add_table(cg, 'ml_native_outputs', sorted(outputs, key=lambda row: row[0]))
    roots = list(dict.fromkeys(cg.global_slots))
    if 'ml_library_init_error' not in roots:
        roots.append('ml_library_init_error')
    cg.data.pad_align(8)
    start = len(cg.data.data)
    cg.data.add_bytes('ml_native_root_addresses', b'\0' * (8 * len(roots)))
    for index, label in enumerate(roots):
        cg.data.add_abs64_patch(start + index * 8, label)
    cg.data.add_bytes('ml_native_roots', b'\0' * 24)
    record = cg.data.labels['ml_native_roots']
    cg.data.add_abs64_patch(record + 8, 'ml_native_root_addresses')
    cg.data.data[record + 16:record + 24] = len(roots).to_bytes(8, 'little')
    _emit_module_init(cg)
    values = (MAGIC, VERSION, config_bits(cg), int(config['api_crc32']), int(config['api_crc32c']),
              0, 0, 0, 0, 0, 0, 0)
    cg.data.pad_align(8)
    cg.data.add_bytes(DESCRIPTOR, b''.join(value.to_bytes(8, 'little') for value in values))
    base = cg.data.labels[DESCRIPTOR]
    for index, target in ((5, 'ml_native_inputs'), (6, 'ml_native_outputs'),
                          (7, 'ml_native_roots'), (8, INIT_LABEL), (9, ATTACHED),
                          (10, 'ml_library_init_state')):
        cg.data.add_abs64_patch(base + index * 8, target)
    start = cg.asm.pos
    cg.asm.mark(config['get_symbol'])
    cg.asm.lea_rax_rip(DESCRIPTOR)
    cg.asm.ret()
    cg.library_exports.append((config['get_symbol'], config['get_symbol'], cg.asm.pos - start))
    return [config['get_symbol'], config['api_crc32'], config['api_crc32c'], config_bits(cg),
            config.get('dependencies', []), sorted(cg.native_semantic_requests)]


def _error(cg, label, message, number=1981):
    cg.rdata.add_obj_string(label, message)
    cg.asm.mov_r64_imm64('rcx', enc_int(number))
    cg.asm.lea_rdx_rip(label)
    cg.asm.call('fn_make_error_const')
    cg.used_helpers.add('fn_make_error_const')


def _emit_module_init(cg):
    a = cg.asm
    a.mark(INIT_LABEL)
    a.sub_rsp_imm8(40)
    a.mov_rax_rip_qword(ATTACHED)
    a.test_r64_r64('rax', 'rax')
    a.jcc('e', 'ml_native_init_invalid')
    a.mov_rax_rip_qword('ml_library_init_state')
    a.cmp_r64_imm('rax', 2)
    a.jcc('e', 'ml_native_init_ok')
    a.cmp_r64_imm('rax', 3)
    a.jcc('e', 'ml_native_init_failed')
    a.test_r64_r64('rax', 'rax')
    a.jcc('ne', 'ml_native_init_invalid')
    a.mov_rax_imm64(1)
    a.mov_rip_qword_rax('ml_library_init_state')
    a.call('__ml_entry')
    a.cmp_r64_imm('rax', enc_void())
    a.jcc('ne', 'ml_native_init_save_error')
    a.mov_r64_imm64('rdx', 2)
    a.mov_rip_qword_rdx('ml_library_init_state')
    a.jmp('ml_native_init_done')
    a.mark('ml_native_init_save_error')
    a.mov_rip_qword_rax('ml_library_init_error')
    a.mov_r64_imm64('rdx', 3)
    a.mov_rip_qword_rdx('ml_library_init_state')
    a.jmp('ml_native_init_done')
    a.mark('ml_native_init_failed')
    a.mov_rax_rip_qword('ml_library_init_error')
    a.jmp('ml_native_init_done')
    a.mark('ml_native_init_invalid')
    _error(cg, 'ml_native_init_error_text', 'Native MiniLang module initialization is cyclic or has no attached runtime')
    a.jmp('ml_native_init_done')
    a.mark('ml_native_init_ok')
    a.mov_rax_imm64(enc_void())
    a.mark('ml_native_init_done')
    a.add_rsp_imm8(40)
    a.ret()


def emit_lookup(cg, table_label, key):
    """Emit lookup of a key in a symbol table, leaving its value in RAX."""
    key_label = 'ml_native_key_' + key.encode('utf-8').hex()
    if key_label not in cg.rdata.labels:
        cg.rdata.add_bytes(key_label, key.encode('utf-8') + b'\0')
    cg.asm.lea_r64_rip('rcx', table_label)
    cg.asm.lea_rdx_rip(key_label)
    cg.asm.call(LOOKUP_LABEL)


def emit_host_attach(cg, descriptor_import_label, expected_crc32, expected_crc32c, host_table_label):
    """Bind one descriptor and publish roots; initialization is a later phase."""
    cg.asm.call_rip_qword(descriptor_import_label)
    cg.asm.mov_r64_r64('rcx', 'rax')
    cg.asm.lea_rdx_rip(host_table_label)
    cg.asm.mov_r64_imm64('r8', expected_crc32)
    cg.asm.mov_r64_imm64('r9', expected_crc32c)
    cg.asm.call(BIND_LABEL)


def emit_host_init(cg, descriptor_import_label):
    """Emit a call to the imported descriptor initialization entry point."""
    cg.asm.call_rip_qword(descriptor_import_label)
    cg.asm.mov_r64_membase_disp('rax', 'rax', 64)
    cg.asm.call_rax()


def emit_host_helpers(cg):
    """Emit descriptor binding and symbol lookup helpers once for this host."""
    if cg.native_host_helpers_emitted:
        return cg
    cg.native_host_helpers_emitted = True
    _ensure_data(cg, ROOTS_HEAD)
    a = cg.asm
    a.mark(LOOKUP_LABEL)
    a.mov_r64_r64('r8', 'rcx')
    a.mark('ml_native_lookup_record')
    a.mov_r64_membase_disp('r9', 'r8', 0)
    a.test_r64_r64('r9', 'r9')
    a.jcc('e', 'ml_native_lookup_missing')
    a.mov_r64_r64('r10', 'rdx')
    a.mov_r64_r64('r11', 'r9')
    a.mark('ml_native_lookup_character')
    a.movzx_r32_membase_disp('eax', 'r10', 0)
    a.movzx_r32_membase_disp('ecx', 'r11', 0)
    a.cmp_r32_r32('eax', 'ecx')
    a.jcc('ne', 'ml_native_lookup_next')
    a.test_r32_r32('eax', 'eax')
    a.jcc('e', 'ml_native_lookup_found')
    a.inc_r64('r10')
    a.inc_r64('r11')
    a.jmp('ml_native_lookup_character')
    a.mark('ml_native_lookup_next')
    a.add_r64_imm('r8', 16)
    a.jmp('ml_native_lookup_record')
    a.mark('ml_native_lookup_found')
    a.mov_r64_membase_disp('rax', 'r8', 8)
    a.ret()
    a.mark('ml_native_lookup_missing')
    a.xor_r32_r32('eax', 'eax')
    a.ret()

    dynamic = 'ml_dynamic_managed_seen' in cg.data.labels
    if dynamic:
        _ensure_data(cg, 'ml_native_next_dynamic_type', DYNAMIC_TYPE_FIRST)
        _ensure_data(cg, DYNAMIC_HEAD)
        a.mark(DYNAMIC_LOOKUP)
        a.mov_rax_rip_qword(DYNAMIC_HEAD)
        a.mark('ml_native_dynamic_scan')
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', 'ml_native_dynamic_missing')
        a.mov_r64_membase_disp('r8', 'rax', 8)
        a.cmp_r64_r64('rcx', 'r8')
        a.jcc('b', 'ml_native_dynamic_next')
        a.mov_r64_membase_disp('r8', 'rax', 16)
        a.cmp_r64_r64('rcx', 'r8')
        a.jcc('ae', 'ml_native_dynamic_missing')
        a.mov_r64_membase_disp('rcx', 'rax', 24)
        a.jmp(LOOKUP_LABEL)
        a.mark('ml_native_dynamic_next')
        a.mov_r64_membase_disp('rax', 'rax', 0)
        a.jmp('ml_native_dynamic_scan')
        a.mark('ml_native_dynamic_missing')
        a.ret()
        a.mark('ml_native_bind_dynamic_descriptor')
        a.mov_r64_imm64('r11', 1)
        a.jmp('ml_native_bind_entry')
    a.mark(BIND_LABEL)
    if dynamic:
        a.xor_r32_r32('r11d', 'r11d')
        a.mark('ml_native_bind_entry')
    saved = ('rbx', 'rbp', 'rsi', 'rdi', 'r12', 'r13', 'r14', 'r15')
    for register in saved:
        a.push_reg(register)
    frame = 56 if dynamic else 40
    a.sub_rsp_imm8(frame)
    if dynamic:
        a.mov_membase_disp_r64('rsp', 32, 'r11')
        a.mov_membase_disp_imm32('rsp', 40, 0, qword=True)
    a.mov_r64_r64('r12', 'rcx')
    a.mov_r64_r64('r13', 'rdx')
    a.mov_r64_r64('r14', 'r8')
    a.mov_r64_r64('r15', 'r9')
    a.test_r64_r64('r12', 'r12')
    a.jcc('e', 'ml_native_bind_bad_abi')
    a.test_r64_r64('r13', 'r13')
    a.jcc('e', 'ml_native_bind_bad_abi')
    a.mov_r64_membase_disp('rax', 'r12', 0)
    a.mov_r64_imm64('r10', MAGIC)
    a.cmp_r64_r64('rax', 'r10')
    a.jcc('ne', 'ml_native_bind_bad_abi')
    for offset, expected in ((8, VERSION), (16, config_bits(cg)), (88, 0)):
        a.mov_r64_membase_disp('rax', 'r12', offset)
        a.cmp_r64_imm('rax', expected)
        a.jcc('ne', 'ml_native_bind_bad_abi')
    a.mov_r64_membase_disp('rax', 'r12', 24)
    a.cmp_r64_r64('rax', 'r14')
    a.jcc('ne', 'ml_native_bind_bad_abi')
    a.mov_r64_membase_disp('rax', 'r12', 32)
    a.cmp_r64_r64('rax', 'r15')
    a.jcc('ne', 'ml_native_bind_bad_abi')
    for offset in (40, 48, 56, 64, 72, 80):
        a.mov_r64_membase_disp('rax', 'r12', offset)
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', 'ml_native_bind_bad_abi')
    a.mov_r64_membase_disp('rax', 'r12', 72)
    a.mov_r64_membase_disp('rax', 'rax', 0)
    a.test_r64_r64('rax', 'rax')
    a.jcc('e', 'ml_native_bind_unattached')
    a.cmp_r64_r64('rax', 'r13')
    a.jcc('e', 'ml_native_bind_ok')
    a.jmp('ml_native_bind_bad_state')
    a.mark('ml_native_bind_unattached')
    a.mov_r64_membase_disp('rax', 'r12', 80)
    a.mov_r64_membase_disp('rax', 'rax', 0)
    a.test_r64_r64('rax', 'rax')
    a.jcc('ne', 'ml_native_bind_bad_state')
    a.xor_r32_r32('ebx', 'ebx')
    a.mark('ml_native_bind_pass')
    if dynamic:
        a.mov_rax_rip_qword('ml_native_next_dynamic_type')
        a.mov_r64_r64('rbp', 'rax')
    a.mov_r64_membase_disp('rdi', 'r12', 40)
    a.mark('ml_native_bind_input')
    a.mov_r64_membase_disp('rdx', 'rdi', 0)
    a.test_r64_r64('rdx', 'rdx')
    a.jcc('e', 'ml_native_bind_pass_done')
    a.mov_r64_membase_disp('r10', 'rdi', 8)
    a.test_r64_r64('r10', 'r10')
    a.jcc('e', 'ml_native_bind_bad_abi')
    if dynamic:
        a.mov_r64_membase_disp('r11', 'rsp', 40)
        a.test_r64_r64('r11', 'r11')
        a.jcc('e', 'ml_native_bind_lookup_input')
        # A late module's semantic bridges know its local classes.
        a.movzx_r32_membase_disp('eax', 'rdx', 0)
        a.cmp_r32_imm('eax', ord('s'))
        a.jcc('e', 'ml_native_bind_next')
        a.mark('ml_native_bind_lookup_input')
    a.mov_r64_r64('rcx', 'r13')
    a.call(LOOKUP_LABEL)
    a.test_r64_r64('rax', 'rax')
    a.jcc('ne', 'ml_native_bind_found')
    a.mov_r64_membase_disp('r10', 'rdi', 0)
    a.movzx_r32_membase_disp('eax', 'r10', 0)
    a.cmp_r32_imm('eax', ord('f'))
    a.jcc('e', 'ml_native_bind_next')
    a.cmp_r32_imm('eax', ord('g'))
    a.jcc('e', 'ml_native_bind_next')
    if dynamic:
        a.mov_r64_membase_disp('r11', 'rsp', 32)
        a.test_r64_r64('r11', 'r11')
        a.jcc('e', 'ml_native_bind_missing')
        # Local initializer state and constructor objects keep their defaults.
        for category in ('i', 'o', 's'):
            a.cmp_r32_imm('eax', ord(category))
            a.jcc('e', 'ml_native_bind_next')
        a.cmp_r32_imm('eax', ord('t'))
        a.jcc('ne', 'ml_native_bind_missing')
        a.movzx_r32_membase_disp('ecx', 'r10', 2)
        a.cmp_r32_imm('ecx', ord('s'))
        a.jcc('ne', 'ml_native_bind_missing')
        # Reserve IDs on validation and write slots only on the second pass.
        a.cmp_r64_imm('rbp', DYNAMIC_TYPE_LIMIT)
        a.jcc('ae', 'ml_native_bind_missing')
        a.mov_r64_r64('rax', 'rbp')
        a.inc_r64('rbp')
        a.jmp('ml_native_bind_found')
    a.jmp('ml_native_bind_missing')
    a.mark('ml_native_bind_found')
    a.test_r64_r64('rbx', 'rbx')
    a.jcc('e', 'ml_native_bind_next')
    a.mov_r64_membase_disp('r10', 'rdi', 8)
    a.mov_membase_disp_r64('r10', 0, 'rax')
    a.mark('ml_native_bind_next')
    a.add_r64_imm('rdi', 16)
    a.jmp('ml_native_bind_input')
    a.mark('ml_native_bind_pass_done')
    a.test_r64_r64('rbx', 'rbx')
    a.jcc('ne', 'ml_native_bind_publish')
    if dynamic:
        a.mov_rax_rip_qword('ml_native_next_dynamic_type')
        a.cmp_r64_r64('rbp', 'rax')
        a.jcc('e', 'ml_native_bind_second_pass')
        a.mov_membase_disp_imm32('rsp', 40, 1, qword=True)
        a.mark('ml_native_bind_second_pass')
    a.mov_r64_imm64('rbx', 1)
    a.jmp('ml_native_bind_pass')
    a.mark('ml_native_bind_publish')
    if dynamic:
        a.mov_r64_membase_disp('rax', 'rsp', 40)
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', 'ml_native_bind_no_dispatch')
        a.mov_r64_membase_disp('rcx', 'r12', 48)
        key_label = 'ml_native_dynamic_key'
        cg.rdata.add_bytes(key_label, b'x:dispatch\0')
        a.lea_r64_rip('rdx', key_label)
        a.call(LOOKUP_LABEL)
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', 'ml_native_bind_no_dispatch')
        a.mov_r64_r64('rdx', 'rax')
        a.mov_rax_rip_qword(DYNAMIC_HEAD)
        a.mov_membase_disp_r64('rdx', 0, 'rax')
        a.mov_rax_rip_qword('ml_native_next_dynamic_type')
        a.mov_membase_disp_r64('rdx', 8, 'rax')
        a.mov_membase_disp_r64('rdx', 16, 'rbp')
        a.mov_rip_qword_rdx(DYNAMIC_HEAD)
        a.mark('ml_native_bind_no_dispatch')
        a.mov_r64_r64('rax', 'rbp')
        a.mov_rip_qword_rax('ml_native_next_dynamic_type')
    a.mov_r64_membase_disp('r10', 'r12', 72)
    a.mov_membase_disp_r64('r10', 0, 'r13')
    a.mov_r64_membase_disp('rdx', 'r12', 56)
    a.mov_rax_rip_qword(ROOTS_HEAD)
    a.mov_membase_disp_r64('rdx', 0, 'rax')
    a.mov_rip_qword_rdx(ROOTS_HEAD)
    a.mark('ml_native_bind_ok')
    a.mov_rax_imm64(enc_void())
    a.jmp('ml_native_bind_return')
    a.mark('ml_native_bind_bad_abi')
    _error(cg, 'ml_native_bad_abi_text', 'Native MiniLang module API, runtime version or GC configuration is incompatible')
    a.jmp('ml_native_bind_return')
    a.mark('ml_native_bind_bad_state')
    _error(cg, 'ml_native_bad_state_text', 'Native MiniLang module is already initialized with another runtime')
    a.jmp('ml_native_bind_return')
    a.mark('ml_native_bind_missing')
    _error(cg, 'ml_native_missing_text', 'Native MiniLang module requires a symbol absent from the host runtime')
    a.mark('ml_native_bind_return')
    a.add_rsp_imm8(frame)
    for register in reversed(saved):
        a.pop_reg(register)
    a.ret()
    return cg

RUNTIME_HELPERS = ('fn_add_array', 'fn_add_bytes', 'fn_add_string', 'fn_alloc', 'fn_box_float', 'fn_build_args', 'fn_builtin_copyArray', 'fn_builtin_copyBytes', 'fn_builtin_copyStringBytes', 'fn_builtin_fillBytes', 'fn_builtin_gc_collect', 'fn_builtin_gc_collect_async', 'fn_builtin_gc_frame_step', 'fn_builtin_gc_set_limit', 'fn_builtin_input', 'fn_builtin_len', 'fn_bytes_alloc', 'fn_bytes_compare', 'fn_bytes_constant_time_eq', 'fn_bytes_endswith', 'fn_bytes_eq', 'fn_bytes_hash', 'fn_bytes_indexof', 'fn_bytes_lastindexof', 'fn_bytes_startswith', 'fn_callStats', 'fn_copy_bytes', 'fn_cpu_init', 'fn_crc32_update_raw', 'fn_crc32c_update_raw', 'fn_decode', 'fn_decode16Z', 'fn_decodeZ', 'fn_decode_slice', 'fn_decref', 'fn_fill_bytes', 'fn_fill_qwords', 'fn_find_byte_forward', 'fn_find_byte_reverse', 'fn_fromHex', 'fn_gc_coalesce_end', 'fn_gc_collect', 'fn_gc_concurrent_cycle', 'fn_gc_concurrent_request', 'fn_gc_concurrent_worker', 'fn_gc_frame_gate', 'fn_gc_free_flatten', 'fn_gc_free_index_update', 'fn_gc_free_merge', 'fn_gc_free_push', 'fn_gc_free_stats', 'fn_gc_free_take', 'fn_gc_lock_profile_clock', 'fn_gc_lock_profile_record', 'fn_gc_lock_stat', 'fn_gc_managed_exit', 'fn_gc_native_enter', 'fn_gc_native_leave', 'fn_gc_reuse_end', 'fn_gc_reuse_publish', 'fn_gc_reuse_snapshot', 'fn_gc_safepoint', 'fn_gc_satb_pop', 'fn_gc_satb_record', 'fn_gc_stage_flush', 'fn_gc_stage_push', 'fn_gc_stat', 'fn_gc_world_resume', 'fn_gc_world_stop', 'fn_heap_bytes_committed', 'fn_heap_bytes_reserved', 'fn_heap_bytes_used', 'fn_heap_count', 'fn_heap_enter', 'fn_heap_free_blocks', 'fn_heap_free_bytes', 'fn_heap_grow', 'fn_heap_leave', 'fn_hex', 'fn_incref', 'fn_init_argvw', 'fn_input', 'fn_int_to_dec', 'fn_make_error_const', 'fn_mem_eq_bytes', 'fn_mem_indexof', 'fn_mem_lastindexof', 'fn_move_bytes', 'fn_native_crc32', 'fn_native_crc32c', 'fn_runtime_cpu_active_features', 'fn_runtime_cpu_features', 'fn_runtime_cpu_set_mask', 'fn_scan_byte2_bytes', 'fn_scan_nul_bytes', 'fn_scan_nul_wchars', 'fn_slice', 'fn_str_eq', 'fn_string_endswith', 'fn_string_eq_ignore_case_ascii', 'fn_string_hash', 'fn_string_indexof', 'fn_string_is_blank_ascii', 'fn_string_join', 'fn_string_lastindexof', 'fn_string_ltrim_ascii', 'fn_string_repeat', 'fn_string_reverse', 'fn_string_rtrim_ascii', 'fn_string_slice', 'fn_string_startswith', 'fn_string_to_lower_ascii', 'fn_string_to_upper_ascii', 'fn_string_trim_ascii', 'fn_strlen', 'fn_sync_enter', 'fn_sync_leave', 'fn_thread_alive', 'fn_thread_alloc', 'fn_thread_close', 'fn_thread_current_logical_id', 'fn_thread_entry', 'fn_thread_id', 'fn_thread_join', 'fn_thread_logical_id', 'fn_thread_new', 'fn_thread_result', 'fn_thread_set_logical_id', 'fn_thread_start', 'fn_thread_status', 'fn_thread_stop', 'fn_thread_stop_requested', 'fn_toFloat', 'fn_toNumber', 'fn_typeName', 'fn_typed_array_element', 'fn_typeof', 'fn_unhandled_error_exit', 'fn_val_eq', 'fn_value_to_string')


def runtime_helpers(cg):
    """Return sorted runtime helper names compatible with the selected heap options."""
    names = set(RUNTIME_HELPERS)
    if not cg.heap_config.get('gc_concurrent'):
        names.difference_update(_CONCURRENT_HELPERS)
    if not cg.heap_config.get('gc_lock_profile'):
        names.difference_update(('fn_gc_lock_profile_clock', 'fn_gc_lock_profile_record'))
    return sorted(names)
