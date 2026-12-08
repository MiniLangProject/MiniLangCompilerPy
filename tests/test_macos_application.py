"""Independent AppKit selector, aggregate-argument and ownership model.

Every callback executes emitted A64. This is not a native WindowServer test;
the checked-in native smoke fixture separately covers that acceptance step.
"""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))
from mlc.compiler import compile_to_exe
from macos_emulator import run_macho, NativeCallback


class AppKitModel:
    def __init__(self):
        # High-bit object references exercise the opaque pointer representation.
        self.next = 0xE100000000010000
        self.classes = {}
        self.class_names = {}
        self.selectors = {}
        self.selector_names = {}
        self.objects = {}
        self.pools = []
        self.methods = {}
        self.registered = set()
        self.events = []
        self.windows = []
        self.main_thread = True
        self.fail_initializer = False
        self.calls = []
        self.launches = 0
        self.constant_mapped = False
        for name in ('NSObject', 'NSApplication', 'NSWindow', 'NSAutoreleasePool',
                     'NSString', 'NSInvocation', 'NSMenu', 'NSMenuItem', 'NSDate'):
            self.make_class(name)
        self.app = self.object('NSApplication', delegate=0, menu=0)
        self.mode = self.object('NSString', text='kCFRunLoopDefaultMode')

    def fresh(self):
        self.next += 16
        return self.next

    def make_class(self, name):
        pointer = self.fresh()
        self.classes[name] = pointer
        self.class_names[pointer] = name
        return pointer

    def object(self, kind, autoreleased=False, **fields):
        pointer = self.fresh()
        self.objects[pointer] = {'kind': kind, 'refs': 1, 'children': [], **fields}
        if autoreleased:
            assert self.pools, f'autorelease outside pool: {kind}'
            self.objects[self.pools[-1]]['temporaries'].append(pointer)
        return pointer

    def retain(self, pointer):
        if pointer:
            assert self.objects[pointer]['refs'] > 0, 'retain after release'
            self.objects[pointer]['refs'] += 1
        return pointer

    def release(self, pointer):
        if not pointer:
            return
        item = self.objects[pointer]
        assert item['refs'] > 0, f'double release: {item}'
        item['refs'] -= 1
        if item['refs'] == 0:
            for child in item['children']:
                self.release(child)

    def own(self, receiver, pointer):
        self.retain(pointer)
        self.objects[receiver]['children'].append(pointer)

    @staticmethod
    def cstring(machine, pointer):
        data = bytearray()
        while machine.mem_read(pointer + len(data), 1) != b'\0':
            data += machine.mem_read(pointer + len(data), 1)
        return data.decode()

    def selector(self, name):
        if name not in self.selectors:
            value = self.fresh()
            self.selectors[name] = value
            self.selector_names[value] = name
        return self.selectors[name]

    def lookup(self, machine, args):
        assert self.cstring(machine, args[1]) == 'NSDefaultRunLoopMode'
        if not self.constant_mapped:
            machine.mem_map(0x62000000, 4096)
            machine.mem_write(0x62000000, struct.pack('<Q', self.mode))
            self.constant_mapped = True
        return 0x62000000

    def allocate_class(self, machine, args):
        assert args[0] == self.classes['NSObject'] and args[2] == 0
        name = self.cstring(machine, args[1])
        assert name not in self.classes
        return self.make_class(name)

    def add_method(self, machine, args):
        name = self.selector_names[args[1]]
        encoding = self.cstring(machine, args[3])
        assert encoding == {'windowWillClose:': 'v@:@', 'applicationShouldTerminate:': 'Q@:@'}[name]
        assert args[0] not in self.registered
        self.methods[name] = args[2]
        return 1

    def register_class(self, machine, args):
        assert args[0] not in self.registered
        self.registered.add(args[0])
        return 0

    def notify_close(self, window):
        item = self.objects[window]
        assert not item['releasedWhenClosed'], 'window would be over-released on close'
        item['visible'] = False
        delegate = item['delegate']
        self.calls.append(('close', window))
        if not delegate:
            return 0
        notification = self.object('NSNotification', subject=window)
        def finish(integer, floating):
            self.release(notification)
            return 0
        return NativeCallback(self.methods['windowWillClose:'],
            (delegate, self.selector('windowWillClose:'), notification), continuation=finish)

    def send(self, machine, args):
        receiver, selector = args[:2]
        name = self.selector_names[selector]
        if receiver == 0:
            return 0  # Objective-C nil messaging.
        if receiver in self.class_names:
            kind = self.class_names[receiver]
            if name in ('alloc', 'new'):
                if kind == 'NSAutoreleasePool':
                    result = self.object(kind, temporaries=[])
                    self.pools.append(result)
                    return result
                return self.object(kind)
            if kind == 'NSApplication' and name == 'sharedApplication':
                return self.app
            if kind == 'NSString' and name == 'stringWithUTF8String:':
                return self.object(kind, True, text=self.cstring(machine, args[2]))
            if kind == 'NSDate' and name == 'dateWithTimeIntervalSinceNow:':
                from unicorn import arm64_const as arm
                seconds = struct.unpack('<d', struct.pack('<Q', machine.reg_read(arm.UC_ARM64_REG_D0)))[0]
                assert 0 < seconds <= 60
                return self.object(kind, True, seconds=seconds)
            if kind == 'NSInvocation' and name == 'invocationWithMethodSignature:':
                invocation = self.object(kind, True, signature=args[2], arguments={})
                self.own(invocation, args[2])
                return invocation
            raise AssertionError(f'unknown class selector {kind}.{name}')
        item = self.objects[receiver]
        assert item['refs'] > 0, f'message {name} to released {item["kind"]}'
        kind = item['kind']
        if name == 'retain':
            return self.retain(receiver)
        if name == 'release':
            self.release(receiver)
            return 0
        if name == 'drain' and kind == 'NSAutoreleasePool':
            assert self.pools.pop() == receiver
            for pointer in item['temporaries']:
                self.release(pointer)
            self.release(receiver)
            return 0
        if name == 'initWithTitle:' and kind == 'NSMenu':
            assert self.objects[args[2]]['kind'] == 'NSString'
            return receiver
        if name == 'initWithTitle:action:keyEquivalent:' and kind == 'NSMenuItem':
            assert self.objects[args[2]]['kind'] == 'NSString'
            assert self.objects[args[4]]['kind'] == 'NSString'
            item['action'] = args[3]
            return receiver
        if name in ('setSubmenu:', 'addItem:') and kind in ('NSMenu', 'NSMenuItem'):
            self.own(receiver, args[2])
            return 0
        if name == 'setTarget:' and kind == 'NSMenuItem':
            item['target'] = args[2]
            return 0
        if name in ('delegate', 'mainMenu') and kind in ('NSApplication', 'NSWindow'):
            return item.get('delegate' if name == 'delegate' else 'menu', 0)
        if name == 'setDelegate:' and kind in ('NSApplication', 'NSWindow'):
            item['delegate'] = args[2]  # weak/assign, owned by MiniLang explicitly.
            return 0
        if name == 'setMainMenu:' and kind == 'NSApplication':
            self.release(item['menu'])
            item['menu'] = self.retain(args[2])
            return 0
        if name == 'setActivationPolicy:' and kind == 'NSApplication':
            assert args[2] == 0
            return 1
        if name == 'finishLaunching' and kind == 'NSApplication':
            self.launches += 1
            return 0
        if name == 'activateIgnoringOtherApps:' and kind == 'NSApplication':
            assert args[2] == 1
            return 0
        if name == 'methodSignatureForSelector:' and kind == 'NSWindow':
            assert self.selector_names[args[2]] == 'initWithContentRect:styleMask:backing:defer:'
            return self.object('NSMethodSignature', True)
        if kind == 'NSMethodSignature':
            if name == 'numberOfArguments':
                return 6
            if name == 'methodReturnLength':
                return 8
        if kind == 'NSInvocation':
            if name == 'setTarget:':
                item['target'] = args[2]
                return 0
            if name == 'setSelector:':
                assert self.selector_names[args[2]] == 'initWithContentRect:styleMask:backing:defer:'
                return 0
            if name == 'setArgument:atIndex:':
                index = args[3]
                size = {2: 32, 3: 8, 4: 8, 5: 1}[index]
                item['arguments'][index] = bytes(machine.mem_read(args[2], size))
                return 0
            if name == 'invoke':
                arguments = item['arguments']
                x, y, width, height = struct.unpack('<dddd', arguments[2])
                assert x == y == 0 and 1 <= width <= 10000 and 1 <= height <= 10000
                assert arguments[3] == struct.pack('<Q', 15)
                assert arguments[4] == struct.pack('<Q', 2)
                assert arguments[5] == b'\0'
                target = item['target']
                if self.fail_initializer:
                    self.release(target)
                    item['result'] = 0
                    return 0
                window = self.objects[target]
                window.update(delegate=0, visible=False, releasedWhenClosed=True)
                view = self.object('NSView')
                window['view'] = view
                window['children'].append(view)
                item['result'] = target
                self.windows.append(target)
                return 0
            if name == 'getReturnValue:':
                machine.mem_write(args[2], struct.pack('<Q', item['result']))
                return 0
        if kind == 'NSWindow':
            if name == 'setReleasedWhenClosed:':
                assert args[2] == 0
                item['releasedWhenClosed'] = False
                return 0
            if name == 'contentView':
                return item['view']
            if name == 'setTitle:':
                item['title'] = self.objects[args[2]]['text']
                return 0
            if name == 'center':
                return 0
            if name == 'makeKeyAndOrderFront:':
                assert args[2] == 0
                item['visible'] = True
                return 0
            if name == 'close':
                return self.notify_close(receiver)
        if kind == 'NSNotification' and name == 'object':
            return item['subject']
        if kind == 'NSApplication':
            if name == 'nextEventMatchingMask:untilDate:inMode:dequeue:':
                assert args[2] == 0xFFFFFFFFFFFFFFFF and args[4] == self.mode and args[5] == 1
                assert args[3] == 0 or self.objects[args[3]]['kind'] == 'NSDate'
                self.calls.append(('next', args[3]))
                if not self.events:
                    return 0
                event = self.events.pop(0)
                self.objects[self.pools[-1]]['temporaries'].append(event)
                return event
            if name == 'sendEvent:':
                event = self.objects[args[2]]
                operation = event['operation']
                self.calls.append(('send', operation))
                if operation == 'close':
                    return self.notify_close(event['window'])
                if operation == 'quit':
                    return NativeCallback(self.methods['applicationShouldTerminate:'],
                        (item['delegate'], self.selector('applicationShouldTerminate:'), self.app))
                assert operation == 'noop'
                return 0
            if name == 'updateWindows':
                return 0
        raise AssertionError(f'unknown instance selector {kind}.{name}')

    def configure(self, machine, args):
        operation = args[0]
        if operation == 0:
            self.events.extend(self.object('NSEvent', operation='noop') for _ in range(3))
        elif operation == 1:
            self.events.append(self.object('NSEvent', operation='close', window=self.windows[-1]))
        elif operation == 2:
            self.events.append(self.object('NSEvent', operation='quit'))
        elif operation == 3:
            self.main_thread = False
        elif operation == 4:
            self.main_thread = True
        elif operation == 5:
            self.fail_initializer = True
        else:
            raise AssertionError(f'unknown configure operation {operation}')
        return 0

    def libraries(self):
        return {
            '/usr/lib/libSystem.B.dylib': {
                'pthread_main_np': lambda machine, args: int(self.main_thread),
                'dlsym': self.lookup,
            },
            '/usr/lib/libobjc.A.dylib': {
                'objc_getClass': lambda machine, args: self.classes.get(self.cstring(machine, args[0]), 0),
                'sel_registerName': lambda machine, args: self.selector(self.cstring(machine, args[0])),
                'objc_msgSend': self.send, 'objc_allocateClassPair': self.allocate_class,
                'objc_registerClassPair': self.register_class,
                'objc_disposeClassPair': lambda machine, args: 0,
                'class_addMethod': self.add_method,
                'objc_getProtocol': lambda machine, args: 0x1111 if self.cstring(machine, args[0]) == 'NSWindowDelegate' else 0x2222,
                'class_addProtocol': lambda machine, args: 1,
            },
            '/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation': {
                'CFRunLoopRunInMode': lambda machine, args: 1,
            },
            '/test/appkit.dylib': {'configure': self.configure},
        }

    def assert_released(self, testcase):
        testcase.assertEqual(self.pools, [])
        testcase.assertEqual(self.objects[self.app]['refs'], 1)
        testcase.assertEqual(self.objects[self.app]['delegate'], 0)
        testcase.assertEqual(self.objects[self.app]['menu'], 0)
        for pointer, item in self.objects.items():
            if pointer not in (self.app, self.mode):
                testcase.assertEqual(item['refs'], 0, f'leaked {item}')


@unittest.skipUnless(importlib.util.find_spec('unicorn'), 'requires optional test-only Unicorn')
class AppKitTests(unittest.TestCase):
    def check_program(self, body, expected):
        source = '''import std.macos.application as app
extern function configure(kind as i32) from "/test/appkit.dylib" symbol "configure" returns i32
function main(args)
''' + body + '\nreturn 0\nend function\n'
        with tempfile.TemporaryDirectory(prefix='minilang-appkit-') as name:
            root = Path(name)
            path = root / 'appkit.ml'
            path.write_text(source)
            output = root / 'appkit.macho'
            compile_to_exe(str(path), str(output), target='macos-arm64', include_dirs=[str(ROOT)])
            images = [('python', output.read_bytes())]
            alternate = os.environ.get('MINILANG_MACOS_ML_COMPILER')
            if alternate:
                output = root / 'appkit.selfhost.macho'
                result = subprocess.run([alternate, str(path), str(output), '--target', 'macos-arm64', '-I', str(ROOT)], capture_output=True, timeout=180)
                self.assertEqual(result.returncode, 0, (result.stdout + result.stderr).decode())
                images.append(('self-hosted', output.read_bytes()))
            for compiler, image in images:
                with self.subTest(compiler=compiler):
                    model = AppKitModel()
                    result = run_macho(image, instruction_limit=25_000_000, native_libraries=model.libraries())
                    self.assertEqual(result, (expected, 0))
                    model.assert_released(self)
                    self.assertEqual(model.launches, 1)

    def test_windows_events_callbacks_and_reinitialize(self):
        self.check_program('''
  application = app.initialize("MiniLang test")
  first = app.createWindow("First", 640, 480)
  print first.isOpen() and first.show()
  print typeof(first.contentView()) == "pointer"
  gc_collect()
  configure(0)
  print app.pumpEvents(10, 2)
  print app.pumpEvents(0, 2)
  configure(1)
  print app.pumpEvents(0)
  print not first.isOpen() and first.close()
  second = app.createWindow("Second", 320, 200)
  configure(2)
  print app.run()
  print not second.isOpen()
  print app.shutdown() and app.shutdown()
  application = app.initialize("Again")
  third = app.createWindow("Third", 100, 100)
  print third.close() and not third.isOpen()
  print app.quit() and app.run() and app.shutdown()
''', b'true\ntrue\n2\n1\n1\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\n')

    def test_main_thread_and_argument_guards(self):
        self.check_program('''
  application = app.initialize("Guards")
  window = app.createWindow("Guarded", 100, 100)
  configure(3)
  print typeof(try(app.initialize())) == "error"
  print typeof(try(app.createWindow("Other", 100, 100))) == "error"
  print typeof(try(window.contentView())) == "error"
  print typeof(try(window.close())) == "error"
  print typeof(try(app.pumpEvents())) == "error"
  print typeof(try(app.run())) == "error"
  print typeof(try(app.quit())) == "error"
  print typeof(try(app.shutdown())) == "error"
  configure(4)
  print typeof(try(app.createWindow("Bad", 0, 100))) == "error"
  print typeof(try(app.createWindow("Bad", 100, 10001))) == "error"
  print typeof(try(app.pumpEvents(-1))) == "error"
  print typeof(try(app.pumpEvents(0, 0))) == "error"
  print window.close()
  print typeof(try(window.contentView())) == "error"
  print app.shutdown()
''', b'true\n' * 15)

    def test_initializer_consumes_failed_allocation(self):
        self.check_program('''
  application = app.initialize("Failure")
  configure(5)
  print typeof(try(app.createWindow("Failure", 100, 100))) == "error"
  print app.shutdown()
''', b'true\ntrue\n')


if __name__ == '__main__':
    unittest.main()
