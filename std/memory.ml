// SPDX-License-Identifier: Apache-2.0

//! Named, bulk-released storage for MiniLang values and binary assets.
package std.memory

import std.ds.hashmap as hm
import std.ds.list as lists
import std.io.file as fileio
import std.bytes as by

const DEFAULT_BLOCK_BYTES = 1048576
const MAX_BLOCK_BYTES = 16777216
const MAX_SNAPSHOT_ASSET_BYTES = 1073741824
const SNAPSHOT_CHUNK_BYTES = 1048576

#if TARGET_OS == "windows"
/// Reserves native backing storage through the current platform allocator.
/// @internal
/// @param address Native region address, or zero when requesting an allocator-selected address.
/// @param size Region or allocation size in bytes.
/// @param allocationType Windows reservation and commitment flags.
/// @param protect Requested Windows page protection flags.
/// @returns Native allocation address or the platform failure sentinel.
extern function _reserve(address as ptr, size as u64, allocationType as u32, protect as u32) from "kernel32.dll" symbol "VirtualAlloc" returns ptr
/// Releases native backing storage through the current platform allocator.
/// @internal
/// @param address Native region address, or zero when requesting an allocator-selected address.
/// @param size Region or allocation size in bytes.
/// @param freeType Windows release flags.
/// @returns Native release status; the platform wrapper interprets success.
extern function _release(address as ptr, size as u64, freeType as u32) from "kernel32.dll" symbol "VirtualFree" returns bool
/// Changes the access protection of a native memory region.
/// @internal
/// @param address Native region address, or zero when requesting an allocator-selected address.
/// @param size Region or allocation size in bytes.
/// @param protection Requested native page protection flags.
/// @param oldProtection Writable buffer receiving the previous Windows protection flags.
/// @returns Native protection status; the platform wrapper interprets success.
extern function _protect(address as ptr, size as u64, protection as u32, oldProtection as bytes) from "kernel32.dll" symbol "VirtualProtect" returns bool
/// Copies managed byte contents into a native destination region.
/// @internal
/// @param destination Native address receiving the copied bytes.
/// @param source Source bytes or native source address, according to the binding signature.
/// @param count Maximum number of bytes to transfer.
/// @returns Native copy result, unused by this module.
extern function _copy(destination as ptr, source as bytes, count as u64) from "kernel32.dll" symbol "RtlMoveMemory" returns ptr
/// Moves bytes between two native addresses.
/// @internal
/// @param destination Native address receiving the copied bytes.
/// @param source Source bytes or native source address, according to the binding signature.
/// @param count Maximum number of bytes to transfer.
/// @returns Native move result, unused by this module.
extern function _copyNative(destination as ptr, source as ptr, count as u64) from "kernel32.dll" symbol "RtlMoveMemory" returns ptr
/// Positions a Windows file handle before a direct region read.
/// @internal
/// @param handle Open native file handle.
/// @param distance Requested signed file-position displacement.
/// @param newPosition Optional native address receiving the resulting file position.
/// @param method Windows file-position origin selector.
/// @returns Whether the requested file-position change succeeded.
extern function _seekFile(handle as ptr, distance as i64, newPosition as ptr, method as u32) from "kernel32.dll" symbol "SetFilePointerEx" returns bool
/// Reads a Windows file handle directly into native region memory.
/// @internal
/// @param handle Open native file handle.
/// @param output Native destination address for the read.
/// @param count Maximum number of bytes to transfer.
/// @param actual Writable buffer receiving the transferred byte count.
/// @param overlapped Optional Windows overlapped-operation pointer.
/// @returns Whether the native read call succeeded.
extern function _readFile(handle as ptr, output as ptr, count as u32, actual as bytes, overlapped as ptr) from "kernel32.dll" symbol "ReadFile" returns bool
#elif TARGET_OS == "minux"
/// Reserves native backing storage through the current platform allocator.
/// @internal
/// @param size Region or allocation size in bytes.
/// @returns Native allocation address or the platform failure sentinel.
extern function _reserve(size as u64) from "libc.so.1" symbol "malloc" returns ptr
/// Releases native backing storage through the current platform allocator.
/// @internal
/// @param address Native region address, or zero when requesting an allocator-selected address.
extern function _release(address as ptr) from "libc.so.1" symbol "free" returns void
/// Copies managed byte contents into a native destination region.
/// @internal
/// @param destination Native address receiving the copied bytes.
/// @param source Source bytes or native source address, according to the binding signature.
/// @param count Maximum number of bytes to transfer.
/// @returns Native copy result, unused by this module.
extern function _copy(destination as ptr, source as bytes, count as u64) from "libc.so.1" symbol "memmove" returns ptr
/// Moves bytes between two native addresses.
/// @internal
/// @param destination Native address receiving the copied bytes.
/// @param source Source bytes or native source address, according to the binding signature.
/// @param count Maximum number of bytes to transfer.
/// @returns Native move result, unused by this module.
extern function _copyNative(destination as ptr, source as ptr, count as u64) from "libc.so.1" symbol "memmove" returns ptr
/// Reads a native file handle at an explicit byte offset.
/// @internal
/// @param handle Open native file handle.
/// @param output Native destination address for the read.
/// @param count Maximum number of bytes to transfer.
/// @param offset Byte offset at which the mapping or read begins.
/// @returns Number of bytes read, or a negative native error result.
extern function _preadFile(handle as int, output as ptr, count as u64, offset as i64) from "libminilang_minux.so" symbol "mlc_pread" returns i64
#else
/// Reserves native backing storage through the current platform allocator.
/// @internal
/// @param address Native region address, or zero when requesting an allocator-selected address.
/// @param size Region or allocation size in bytes.
/// @param protection Requested native page protection flags.
/// @param flags Native mapping flags.
/// @param file Native file descriptor, or -1 for the anonymous mapping used here.
/// @param offset Byte offset at which the mapping or read begins.
/// @returns Native allocation address or the platform failure sentinel.
extern function _reserve(address as ptr, size as u64, protection as i32, flags as i32, file as i32, offset as i64) from "libc.so.6" symbol "mmap" returns ptr
/// Releases native backing storage through the current platform allocator.
/// @internal
/// @param address Native region address, or zero when requesting an allocator-selected address.
/// @param size Region or allocation size in bytes.
/// @returns Native release status; the platform wrapper interprets success.
extern function _release(address as ptr, size as u64) from "libc.so.6" symbol "munmap" returns i32
/// Changes the access protection of a native memory region.
/// @internal
/// @param address Native region address, or zero when requesting an allocator-selected address.
/// @param size Region or allocation size in bytes.
/// @param protection Requested native page protection flags.
/// @returns Native protection status; the platform wrapper interprets success.
extern function _protect(address as ptr, size as u64, protection as i32) from "libc.so.6" symbol "mprotect" returns i32
/// Copies managed byte contents into a native destination region.
/// @internal
/// @param destination Native address receiving the copied bytes.
/// @param source Source bytes or native source address, according to the binding signature.
/// @param count Maximum number of bytes to transfer.
/// @returns Native copy result, unused by this module.
extern function _copy(destination as ptr, source as bytes, count as u64) from "libc.so.6" symbol "memmove" returns ptr
/// Moves bytes between two native addresses.
/// @internal
/// @param destination Native address receiving the copied bytes.
/// @param source Source bytes or native source address, according to the binding signature.
/// @param count Maximum number of bytes to transfer.
/// @returns Native move result, unused by this module.
extern function _copyNative(destination as ptr, source as ptr, count as u64) from "libc.so.6" symbol "memmove" returns ptr
/// Reads a native file handle at an explicit byte offset.
/// @internal
/// @param handle Open native file handle.
/// @param output Native destination address for the read.
/// @param count Maximum number of bytes to transfer.
/// @param offset Byte offset at which the mapping or read begins.
/// @returns Number of bytes read, or a negative native error result.
extern function _preadFile(handle as int, output as ptr, count as u64, offset as i64) from "libc.so.6" symbol "pread" returns i64
#endif

/// Tracks a native backing allocation and its consumed byte count.
/// @internal
struct Block
  address
  capacity
  used
end struct

/// A view into a Space. The address is invalid after Space.close().
struct Blob
  space
  address
  size

  /// Returns the byte length recorded for this blob.
  /// Returns: The blob payload length, including after its owning space is closed.
  function len()
    return this.size
  end function

  /// Copy a range to an ordinary MiniLang bytes object.
  /// Returns: A managed bytes copy, or an error for a closed space or invalid range.
  /// @param offset Zero-based byte offset within this blob.
  /// @param count Number of bytes to copy, including zero.
  function read(offset, count)
    return std.memory.readBlob(this, offset, count)
  end function

  /// Copies this entire blob into an ordinary managed bytes value.
  /// Returns: The copied bytes, or an error if the owning space is closed.
  function toBytes()
    return this.read(0, this.size)
  end function

  /// Native payload address for APIs that accept ptr. Caller owns its lifetime.
  /// Returns: The native payload address, or zero when the owning space is closed.
  function nativePtr()
    if this.space.closed then return 0 end if
    return this.address
  end function
end struct

/// A named group of values with stable addresses and bulk release.
struct Space
  name
  blocks
  index
  names
  objectInfo
  nextBlockBytes
  bytesUsed
  bytesReserved
  sealed
  closed

  /// Registers an empty named space with the default initial block capacity.
  /// Returns: The new Space, or an error for an invalid or duplicate name.
  /// @param name Non-empty unique name for the live space.
  static function new(name)
    return std.memory.create(name)
  end function

  /// Registers a space with a requested minimum initial block capacity.
  /// Returns: The new Space with page-rounded capacity, or a validation error.
  /// @param name Non-empty unique name for the live space.
  /// @param minimumBytes Requested initial capacity in bytes, from 1 through MAX_SNAPSHOT_ASSET_BYTES.
  static function withCapacity(name, minimumBytes)
    return std.memory.createWithCapacity(name, minimumBytes)
  end function

  /// Restores a named space from an MLSPACE1 or MLSPACE2 snapshot.
  /// Returns: The restored Space, or an I/O, format or duplicate-name error.
  /// @param path Snapshot file to read.
  static function fromFile(path)
    return std.memory.fromFile(path)
  end function

  /// Clones managed bytes into this space under a new asset name.
  /// Returns: Region-owned bytes, or an error for invalid input or unavailable storage.
  /// @param name Non-empty asset name not already registered in this space.
  /// @param data Managed bytes value to clone.
  function addBytes(name, data)
    return std.memory.addBytes(this, name, data)
  end function

  /// Copies bytes into this space as a native Blob view.
  /// Returns: The new Blob, or an error for invalid input or unavailable storage.
  /// @param name Non-empty asset name not already registered in this space.
  /// @param data Managed bytes value to copy.
  function addBlob(name, data)
    return std.memory.addBlob(this, name, data)
  end function

  /// Clone a supported MiniLang value graph into this space.
  /// Returns: The region-owned clone, or an error; failed allocations are rolled back.
  /// @param name Non-empty unused asset name.
  /// @param value Supported self-contained MiniLang value graph to clone.
  function add(name, value)
    return std.memory.add(this, name, value)
  end function

  /// Build a value and then clone its graph into this space.
  /// Returns: The cloned result, or the loader or storage error.
  /// @param name Non-empty unused name for the generated asset.
  /// @param loader Zero-argument function producing the value graph.
  function load(name, loader)
    return std.memory.load(this, name, loader)
  end function

  /// Loads a file directly into a region-owned MiniLang bytes object.
  /// Returns: Region-owned bytes, or an I/O, validation or allocation error.
  /// @param name Non-empty unused asset name.
  /// @param path File whose complete contents are loaded.
  function loadBytes(name, path)
    return std.memory.loadBytes(this, name, path)
  end function

  /// Loads file contents directly into a native Blob in this space.
  /// Returns: The new Blob, or an I/O, validation or allocation error.
  /// @param name Non-empty unused asset name.
  /// @param path File whose complete contents are loaded.
  function loadBlob(name, path)
    return std.memory.loadBlob(this, name, path)
  end function

  /// Looks up a named asset in this space.
  /// Returns: The stored value, or void if absent or this space is closed.
  /// @param name Asset name to look up.
  function get(name)
    return std.memory.asset(this, name)
  end function

  /// Checks whether this open space contains an asset name.
  /// Returns: True when the name is present; false for missing names or a closed space.
  /// @param name Asset name to test.
  function has(name)
    return std.memory.has(this, name)
  end function

  /// Removes an asset name without reclaiming its backing allocation.
  /// Returns: True when removed; false for a missing asset or a closed or sealed space.
  /// @param name Asset name to remove.
  function remove(name)
    return std.memory.remove(this, name)
  end function

  /// Reject further writes and protect completed OS memory mappings.
  /// Returns: True when sealed, or an error; MinUX uses a logical seal without page protection.
  function seal()
    return std.memory.seal(this)
  end function

  /// Writes this space and its named assets to a versioned snapshot.
  /// Returns: Number of snapshot bytes written, or an error.
  /// @param path Destination file, created or replaced by the file API.
  function save(path)
    return std.memory.save(this, path)
  end function

  /// Release every native block and remove the global name.
  /// Returns: True if already closed or all block releases succeeded; false on release failure.
  function close()
    return std.memory.close(this)
  end function
end struct

// Imported module globals must have constexpr initializers.
_spaces = void

/// Creates and registers an empty space using the default block capacity.
/// Returns: The new Space, or an invalid-name or duplicate-name error.
/// @param name Non-empty unique live-space name.
function synchronized create(name)
  return createWithCapacity(name, DEFAULT_BLOCK_BYTES)
end function

/// Creates a named space with page-rounded initial block capacity.
/// Returns: The new Space, or an invalid-name, duplicate-name or capacity error.
/// @param name Non-empty unique live-space name.
/// @param minimumBytes Minimum first-block capacity, between 1 and MAX_SNAPSHOT_ASSET_BYTES.
function synchronized createWithCapacity(name, minimumBytes)
  global _spaces
  if typeof(name) != "string" or len(name) == 0 then return error(1, "std.memory: invalid space name") end if
  if typeof(minimumBytes) != "int" or minimumBytes < 1 or minimumBytes > MAX_SNAPSHOT_ASSET_BYTES then return error(1, "std.memory: invalid initial capacity") end if
  if _spaces == void then _spaces = hm.HashMap.new() end if
  if _spaces.has(name) then return error(1, "std.memory: duplicate space name") end if
  capacity = ((minimumBytes + 4095) div 4096) * 4096
  space = Space(name, lists.List.new(), hm.HashMap.new(), lists.List.new(), hm.HashMap.new(), capacity, 0, 0, false, false)
  _spaces.set(name, space)
  return space
end function

/// Find a live space by name, or return void.
/// Returns: The matching Space, or void when no such space is registered.
/// @param name Registered live-space name to look up.
function synchronized get(name)
  if _spaces == void then return end if
  return _spaces.get(name)
end function

/// Looks up an asset in an open memory space.
/// Returns: The stored value, or void if the space is invalid, closed or the name is absent.
/// @param space Space owning the named asset.
/// @param name Asset key to look up.
function synchronized asset(space, name)
  if not (space is Space) or space.closed then return end if
  return space.index.get(name)
end function

/// Tests for an asset name in a live space.
/// Returns: True if the name exists; false for invalid or closed spaces and missing names.
/// @param space Space whose asset index is queried.
/// @param name Asset name to test.
function synchronized has(space, name)
  if not (space is Space) or space.closed then return false end if
  return space.index.has(name)
end function

/// Remove a name. Storage is retained until close(), as with an arena.
/// Returns: True if the name was removed; otherwise false. The underlying allocation remains owned by the space.
/// @param space Open, unsealed Space containing the asset.
/// @param name Asset name to remove.
function synchronized remove(space, name)
  if not (space is Space) or space.closed or space.sealed then return false end if
  if not space.index.remove(name) then return false end if
  if space.names.len() > 0 then
    for i = 0 to space.names.len() - 1
      if space.names.get(i) == name then space.names.removeAt(i); return true end if
    end for
  end if
  return true
end function

/// Copies a validated range from a live native blob into managed bytes.
/// Returns: The copied managed bytes, or an error for a closed space or invalid range.
/// @param blob Blob whose owning space must still be open.
/// @param offset Zero-based start position in the blob.
/// @param count Non-negative number of bytes within the blob bounds.
function synchronized readBlob(blob, offset, count)
  if blob.space.closed then return error(1, "std.memory: space is closed") end if
  if typeof(offset) != "int" or typeof(count) != "int" or offset < 0 or count < 0 or offset > blob.size or count > blob.size - offset then
    return error(1, "std.memory: invalid blob range")
  end if
  output = bytes(count, 0)
  if count > 0 then _copyNative(nativeBytesPtr(output), blob.address + offset, count) end if
  return output
end function

/// Obtains a writable native backing block for region storage.
/// Returns: The native allocation result; zero or -1 indicates allocation failure.
/// @internal
/// @param size Requested block size in bytes.
function _allocate(size)
#if TARGET_OS == "windows"
  return _reserve(0, size, 0x3000, 0x04)
#elif TARGET_OS == "minux"
  return _reserve(size)
#else
  return _reserve(0, size, 3, 0x22, -1, 0)
#endif
end function

/// Releases a native backing block using the target allocator.
/// Returns: Whether release succeeded; the MinUX free wrapper reports true.
/// @internal
/// @param address Native address returned by the allocation wrapper.
/// @param size Size of the original allocation in bytes.
function _free(address, size)
#if TARGET_OS == "windows"
  return _release(address, 0, 0x8000)
#elif TARGET_OS == "minux"
  _release(address)
  return true
#else
  return _release(address, size) == 0
#endif
end function

/// Applies read-only protection where the target allocator supports it.
/// Returns: Whether protection succeeded; MinUX returns true for its logical seal.
/// @internal
/// @param address Start of an allocated native block.
/// @param size Mapped block size in bytes.
function _readOnly(address, size)
#if TARGET_OS == "windows"
  previous = bytes(4, 0)
  return _protect(address, size, 0x02, previous)
#elif TARGET_OS == "minux"
  // MinUX currently provides a logical seal; its libc snapshot allocator is malloc.
  return true
#else
  return _protect(address, size, 1) == 0
#endif
end function

/// Allocates aligned payload storage from existing or newly acquired space blocks.
/// Returns: The native payload address, or zero for an empty request or failed allocation.
/// @internal
/// @param space Open Space whose allocation bookkeeping is updated.
/// @param size Requested payload size before eight-byte alignment.
function _take(space, size)
  if size == 0 then return 0 end if
  size = ((size + 7) div 8) * 8
  if space.blocks.len() > 0 then
    block = space.blocks.last()
    if size <= block.capacity - block.used then
      address = block.address + block.used
      block.used = block.used + size
      space.bytesUsed = space.bytesUsed + size
      return address
    end if
  end if
  capacity = space.nextBlockBytes
  if size > MAX_BLOCK_BYTES and size > capacity then
    capacity = ((size + 4095) div 4096) * 4096
  else
    while capacity < size
      capacity = capacity * 2
    end while
  end if
  address = _allocate(capacity)
  if address == 0 or address == -1 then return 0 end if
  block = Block(address, capacity, size)
  space.blocks.add(block)
  space.bytesUsed = space.bytesUsed + size
  space.bytesReserved = space.bytesReserved + capacity
  if capacity < MAX_BLOCK_BYTES then
    space.nextBlockBytes = capacity * 2
  else
    space.nextBlockBytes = MAX_BLOCK_BYTES
  end if
  return address
end function

/// Restores allocation bookkeeping after a failed asset operation.
/// @internal
/// @param space Space whose provisional allocations are discarded.
/// @param blockCount Number of blocks before the operation.
/// @param lastUsed Previous used-byte count in the last pre-existing block.
/// @param bytesUsed Previous total consumed-byte count.
/// @param bytesReserved Previous total reserved-byte count.
/// @param nextBlockBytes Previous capacity planned for the next native block.
/// @param created Optional list of provisional object addresses to remove from objectInfo.
function _rollback(space, blockCount, lastUsed, bytesUsed, bytesReserved, nextBlockBytes, created)
  if created != void and created.len() > 0 then
    for i = 0 to created.len() - 1
      space.objectInfo.remove(created.get(i))
    end for
  end if
  while space.blocks.len() > blockCount
    block = space.blocks.pop()
    _free(block.address, block.capacity)
  end while
  if blockCount > 0 then space.blocks.last().used = lastUsed end if
  space.bytesUsed = bytesUsed
  space.bytesReserved = bytesReserved
  space.nextBlockBytes = nextBlockBytes
end function

/// Allocates and registers an empty native Blob for a new asset name.
/// Returns: The registered Blob, or a validation or allocation error.
/// @internal
/// @param space Space supplying payload storage and the asset index.
/// @param name Non-empty asset name not already present.
/// @param size Payload length from zero through MAX_SNAPSHOT_ASSET_BYTES.
function _newBlob(space, name, size)
  if typeof(name) != "string" or len(name) == 0 or space.index.has(name) then return error(1, "std.memory: invalid or duplicate asset name") end if
  if typeof(size) != "int" or size < 0 or size > MAX_SNAPSHOT_ASSET_BYTES then return error(1, "std.memory: invalid asset size") end if
  address = _take(space, size)
  if size > 0 and address == 0 then return error(1, "std.memory: allocation failed") end if
  blob = Blob(space, address, size)
  space.index.set(name, blob)
  space.names.add(name)
  return blob
end function

/// Reads a native four-byte little-endian word through a managed scratch buffer.
/// Returns: The unsigned 32-bit word.
/// @internal
/// @param address Native source address with at least four readable bytes.
/// @param scratch Writable managed buffer of at least four bytes.
function _readU32At(address, scratch)
  _copyNative(nativeBytesPtr(scratch), address, 4)
  return by.readU32LE(scratch, 0)
end function

/// Decodes an aligned x64 object pointer from a native value slot.
/// Returns: The pointer, zero for an immediate value, or -1 for an unsupported high address.
/// @internal
/// @param address Native source address with eight readable bytes.
/// @param scratch Writable managed buffer of at least eight bytes.
function _readPointerAt(address, scratch)
  _copyNative(nativeBytesPtr(scratch), address, 8)
  if (scratch[0] & 7) != 0 then return 0 end if
  high = by.readU32LE(scratch, 4)
  // User-mode object addresses fit below 2^48 on current x64 targets.
  if high > 65535 then return -1 end if
  return by.readU32LE(scratch, 0) + high * 4294967296
end function

/// Writes an x64 raw value into a native eight-byte slot.
/// @internal
/// @param address Native destination address with eight writable bytes.
/// @param raw Raw value bits to encode in little-endian order.
/// @param scratch Writable managed buffer of at least eight bytes.
function _writePointerAt(address, raw, scratch)
  by.writeU32LE(scratch, 0, raw & 0xFFFFFFFF)
  by.writeU32LE(scratch, 4, raw >> 32)
  _copy(address, scratch, 8)
end function

/// Copies one supported heap object and queues reference-bearing payloads for graph traversal.
/// Returns: The immediate value or region-owned clone, or a validation or allocation error.
/// @internal
/// @param space Space receiving the object copy.
/// @param value Immediate value or supported object to copy.
/// @param heapBase Beginning of the current managed heap region.
/// @param heapFrontier End of the currently allocated managed heap range.
/// @param memo Map from source object addresses to previously cloned addresses.
/// @param pending Queue receiving payloads whose child references still require copying.
/// @param roots List keeping original managed values alive during copying.
/// @param scratch Eight-byte scratch buffer for headers and pointer slots.
/// @param created List receiving cloned addresses for failure rollback.
function _cloneShallow(space, value, heapBase, heapFrontier, memo, pending, roots, scratch, created)
  raw = nativeRawValue(value)
  if raw == 0 or (raw & 7) != 0 then return value end if
  inHeap = raw >= heapBase + 8 and raw < heapFrontier
  existing = memo.get(raw)
  if typeof(existing) == "int" then return nativeValueFromRaw(existing) end if
  if value is Space or value is Blob then return error(1, "std.memory: space metadata cannot be cloned") end if
  kind = _readU32At(raw, scratch) & 255
  payload = 0
  if kind == 1 then
    payload = 9 + _readU32At(raw + 4, scratch)
  else
    if kind == 2 or kind == 13 then
      count = _readU32At(raw + 4, scratch)
      if count > 134217727 then return error(1, "std.memory: array is too large") end if
      payload = 8 + count * 8
    else
      if kind == 4 then
        payload = 16
      else
        if kind == 5 then
          total = _readU32At(raw - 8, scratch) & -8
          if total < 16 or total > MAX_SNAPSHOT_ASSET_BYTES or (total & 7) != 0 then return error(1, "std.memory: invalid struct block") end if
          payload = total - 8
        else
          if kind == 10 then
            payload = 8 + _readU32At(raw + 4, scratch)
          else
            return error(1, "std.memory: unsupported object kind " + kind)
          end if
        end if
      end if
    end if
  end if
  storedKind = kind
  if kind == 5 and nativeIsBinaryStruct(value) then
    storedKind = 14
    logicalPayload = ((nativeBinarySize(value) + 15) div 8) * 8
    if logicalPayload > payload then return error(1, "std.memory: invalid binary struct block") end if
    payload = logicalPayload
  end if
  if payload < 8 or payload > MAX_SNAPSHOT_ASSET_BYTES - 8 then return error(1, "std.memory: invalid object size") end if
  if inHeap and payload > heapFrontier - raw then return error(1, "std.memory: invalid heap object size") end if
  total = ((payload + 15) div 8) * 8
  destination = _take(space, total)
  if destination == 0 then return error(1, "std.memory: allocation failed") end if
  _writePointerAt(destination, total, scratch)
  _copyNative(destination + 8, raw, payload)
  cloneRaw = destination + 8
  memo.set(raw, cloneRaw)
  space.objectInfo.set(cloneRaw, (payload << 8) | storedKind)
  created.add(cloneRaw)
  roots.add(value)
  if kind == 2 or storedKind == 5 or (storedKind == 14 and nativeBinaryRefOffset(value, 0) >= 0) then pending.add([raw, cloneRaw, payload, storedKind]) end if
  return nativeValueFromRaw(cloneRaw)
end function

/// Clones a value graph while preserving shared references through an address memo.
/// Returns: The cloned graph root, or an unsupported-object, pointer or allocation error.
/// @internal
/// @param space Destination Space for the complete supported value graph.
/// @param value Root value to copy.
/// @param created List receiving allocated object addresses for rollback.
function _cloneGraph(space, value, created)
  heapBase = nativeHeapBase()
  heapFrontier = nativeHeapFrontier()
  memo = hm.HashMap.new()
  pending = lists.List.new()
  roots = lists.List.new()
  scratch = bytes(8, 0)
  result = try(_cloneShallow(space, value, heapBase, heapFrontier, memo, pending, roots, scratch, created))
  if typeof(result) == "error" then return result end if
  while not pending.isEmpty()
    task = pending.pop()
    source = task[0]
    destination = task[1]
    payload = task[2]
    fieldCount = (payload - 8) div 8
    if task[3] == 2 then fieldCount = _readU32At(source + 4, scratch) end if
    if task[3] == 14 then
      fieldCount = 0
      while nativeBinaryRefOffset(nativeValueFromRaw(source), fieldCount) >= 0
        fieldCount = fieldCount + 1
      end while
    end if
    if fieldCount > 0 then
    for i = 0 to fieldCount - 1
      fieldOffset = 8 + i * 8
      if task[3] == 14 then fieldOffset = 8 + nativeBinaryRefOffset(nativeValueFromRaw(source), i) end if
      childRaw = _readPointerAt(source + fieldOffset, scratch)
      if childRaw < 0 then return error(1, "std.memory: invalid pointer in value graph") end if
      if childRaw != 0 then
        child = nativeValueFromRaw(childRaw)
        copied = try(_cloneShallow(space, child, heapBase, heapFrontier, memo, pending, roots, scratch, created))
        if typeof(copied) == "error" then return copied end if
        _writePointerAt(destination + fieldOffset, nativeRawValue(copied), scratch)
      end if
    end for
    end if
  end while
  return result
end function

/// Copy a self-contained value graph so ordinary MiniLang field/array access
/// works on the returned region-owned value.
/// Returns: The region-owned graph root, or an error after rolling back provisional allocations.
/// @param space Open, unsealed Space receiving the graph.
/// @param name Non-empty unused asset name.
/// @param value Supported self-contained MiniLang value graph to clone.
function synchronized add(space, name, value)
  if not (space is Space) or space.closed then return error(1, "std.memory: space is closed") end if
  if space.sealed then return error(1, "std.memory: space is sealed") end if
  if typeof(name) != "string" or len(name) == 0 or space.index.has(name) then return error(1, "std.memory: invalid or duplicate asset name") end if
  blockCount = space.blocks.len()
  lastUsed = 0
  if blockCount > 0 then lastUsed = space.blocks.last().used end if
  bytesUsed = space.bytesUsed
  bytesReserved = space.bytesReserved
  nextBlockBytes = space.nextBlockBytes
  created = lists.List.new()
  cloned = try(_cloneGraph(space, value, created))
  if typeof(cloned) == "error" then
    _rollback(space, blockCount, lastUsed, bytesUsed, bytesReserved, nextBlockBytes, created)
    return cloned
  end if
  space.index.set(name, cloned)
  space.names.add(name)
  return cloned
end function

/// Invokes a loader and stores a clone of its successful value graph.
/// Returns: The cloned value, or a callback, argument or storage error.
/// @param space Destination Space passed to add after the callback succeeds.
/// @param name Name for the new asset.
/// @param loader Zero-argument function producing the value to store.
function load(space, name, loader)
  if typeof(loader) != "function" then return error(1, "std.memory: expected loader function") end if
  value = try(loader())
  if typeof(value) == "error" then return value end if
  return add(space, name, value)
end function

/// Copy a byte sequence as an ordinary region-owned MiniLang bytes object.
/// Returns: Region-owned bytes, or a validation or storage error.
/// @param space Open, unsealed destination Space.
/// @param name Non-empty unused asset name.
/// @param data Managed bytes value to copy.
function addBytes(space, name, data)
  if typeof(data) != "bytes" then return error(1, "std.memory: expected bytes") end if
  return add(space, name, data)
end function

/// Copy a byte sequence as a native Blob for pointer-based APIs.
/// Returns: The registered Blob, or a validation or allocation error.
/// @param space Open, unsealed destination Space.
/// @param name Non-empty unused asset name.
/// @param data Managed bytes value copied into the native payload.
function synchronized addBlob(space, name, data)
  if not (space is Space) or space.closed then return error(1, "std.memory: space is closed") end if
  if space.sealed then return error(1, "std.memory: space is sealed") end if
  if typeof(data) != "bytes" then return error(1, "std.memory: expected bytes") end if
  size = len(data)
  blob = _newBlob(space, name, size)
  if typeof(blob) == "error" then return blob end if
  if size > 0 then _copy(blob.address, data, size) end if
  return blob
end function

/// Read a file directly into a native region block without a full managed copy.
/// Returns: True when all bytes were copied, or an I/O or premature-end error.
/// @internal
/// @param file Open FileHandle with a readable nativeHandle.
/// @param address Native destination region with at least size writable bytes.
/// @param size Number of bytes to read from the beginning of the file.
function _readIntoRegion(file, address, size)
  position = 0
  while position < size
    requested = size - position
    if requested > SNAPSHOT_CHUNK_BYTES then requested = SNAPSHOT_CHUNK_BYTES end if
#if TARGET_OS == "windows"
    if not _seekFile(file.nativeHandle, position, 0, 0) then return error(1, "std.memory: file seek failed") end if
    actualRaw = bytes(4, 0)
    if not _readFile(file.nativeHandle, address + position, requested, actualRaw, 0) then return error(1, "std.memory: file read failed") end if
    actual = by.readU32LE(actualRaw, 0)
#else
    actual = _preadFile(file.nativeHandle, address + position, requested, position)
#endif
    if actual <= 0 then return error(1, "std.memory: unexpected end of file") end if
    position = position + actual
  end while
  return true
end function

/// Loads an entire file into native region memory and registers a Blob.
/// Returns: The registered Blob, or an error; provisional allocations are rolled back on read or close failure.
/// @param space Open, unsealed destination Space.
/// @param name Non-empty unused asset name.
/// @param path Input file whose contents must fit MAX_SNAPSHOT_ASSET_BYTES.
function synchronized loadBlob(space, name, path)
  if not (space is Space) or space.closed then return error(1, "std.memory: space is closed") end if
  if space.sealed then return error(1, "std.memory: space is sealed") end if
  if typeof(name) != "string" or len(name) == 0 or space.index.has(name) then return error(1, "std.memory: invalid or duplicate asset name") end if
  file = fileio.FileHandle.openRead(path)
  if typeof(file) == "error" then return file end if
  size = try(file.size())
  if typeof(size) == "error" then file.close(); return size end if
  if size < 0 or size > MAX_SNAPSHOT_ASSET_BYTES then file.close(); return error(1, "std.memory: file exceeds asset size limit") end if
  blockCount = space.blocks.len()
  lastUsed = 0
  if blockCount > 0 then lastUsed = space.blocks.last().used end if
  bytesUsed = space.bytesUsed
  bytesReserved = space.bytesReserved
  nextBlockBytes = space.nextBlockBytes
  address = _take(space, size)
  if size > 0 and address == 0 then file.close(); return error(1, "std.memory: allocation failed") end if
  result = try(_readIntoRegion(file, address, size))
  if typeof(result) == "error" then
    file.close()
    _rollback(space, blockCount, lastUsed, bytesUsed, bytesReserved, nextBlockBytes, void)
    return result
  end if
  closed = try(file.close())
  if typeof(closed) == "error" then
    _rollback(space, blockCount, lastUsed, bytesUsed, bytesReserved, nextBlockBytes, void)
    return closed
  end if
  blob = Blob(space, address, size)
  space.index.set(name, blob)
  space.names.add(name)
  return blob
end function

/// Load a file as an ordinary bytes value, directly into region memory.
/// Returns: The region-owned bytes object, or an I/O, validation or allocation error.
/// @param space Open, unsealed destination Space.
/// @param name Non-empty unused asset name.
/// @param path Input file whose contents must fit the region bytes-object size limit.
function synchronized loadBytes(space, name, path)
  if not (space is Space) or space.closed then return error(1, "std.memory: space is closed") end if
  if space.sealed then return error(1, "std.memory: space is sealed") end if
  if typeof(name) != "string" or len(name) == 0 or space.index.has(name) then return error(1, "std.memory: invalid or duplicate asset name") end if
  file = fileio.FileHandle.openRead(path)
  if typeof(file) == "error" then return file end if
  size = try(file.size())
  if typeof(size) == "error" then file.close(); return size end if
  if size < 0 or size > MAX_SNAPSHOT_ASSET_BYTES - 16 then file.close(); return error(1, "std.memory: file exceeds asset size limit") end if
  total = ((size + 23) div 8) * 8
  blockCount = space.blocks.len()
  lastUsed = 0
  if blockCount > 0 then lastUsed = space.blocks.last().used end if
  bytesUsed = space.bytesUsed
  bytesReserved = space.bytesReserved
  nextBlockBytes = space.nextBlockBytes
  address = _take(space, total)
  if address == 0 then file.close(); return error(1, "std.memory: allocation failed") end if
  scratch = bytes(8, 0)
  _writePointerAt(address, total, scratch)
  by.writeU32LE(scratch, 0, 10)
  by.writeU32LE(scratch, 4, size)
  _copy(address + 8, scratch, 8)
  result = try(_readIntoRegion(file, address + 16, size))
  if typeof(result) == "error" then
    file.close()
    _rollback(space, blockCount, lastUsed, bytesUsed, bytesReserved, nextBlockBytes, void)
    return result
  end if
  closed = try(file.close())
  if typeof(closed) == "error" then
    _rollback(space, blockCount, lastUsed, bytesUsed, bytesReserved, nextBlockBytes, void)
    return closed
  end if
  value = nativeValueFromRaw(address + 8)
  space.objectInfo.set(address + 8, ((8 + size) << 8) | 10)
  space.index.set(name, value)
  space.names.add(name)
  return value
end function

/// Prevents new assets and protects existing native blocks against writes where supported.
/// Returns: True when sealed, or an invalid-space or protection error. MinUX uses a logical seal.
/// @param space Open Space to seal; an already sealed space succeeds immediately.
function synchronized seal(space)
  if not (space is Space) or space.closed then return error(1, "std.memory: space is closed") end if
  if space.sealed then return true end if
  space.sealed = true
  if space.blocks.len() > 0 then
    for i = 0 to space.blocks.len() - 1
      block = space.blocks.get(i)
      if not _readOnly(block.address, block.capacity) then return error(1, "std.memory: read-only protection failed") end if
    end for
  end if
  return true
end function

/// Unregisters a space, invalidates its assets and releases every native backing block.
/// Returns: True if already closed or all releases succeeded; false for an invalid Space or release failure.
/// @param space Space to close; repeated closure is accepted.
function synchronized close(space)
  if not (space is Space) then return false end if
  if space.closed then return true end if
  space.closed = true
  if _spaces != void then _spaces.remove(space.name) end if
  ok = true
  if space.blocks.len() > 0 then
    for i = 0 to space.blocks.len() - 1
      block = space.blocks.get(i)
      if not _free(block.address, block.capacity) then ok = false end if
    end for
  end if
  space.blocks.clear()
  space.index.clear()
  space.names.clear()
  space.objectInfo.clear()
  space.bytesUsed = 0
  space.bytesReserved = 0
  return ok
end function

/// Write a versioned snapshot of all named binary assets.
/// Returns: Number of bytes written, or a validation or I/O error.
/// @param space Open Space whose named assets are serialized; value graphs select MLSPACE2 automatically.
/// @param path Destination snapshot file to create or replace.
function synchronized save(space, path)
  if not (space is Space) or space.closed then return error(1, "std.memory: space is closed") end if
  if typeof(path) != "string" or len(path) == 0 then return error(1, "std.memory: invalid path") end if
  count = space.names.len()
  if count > 1000000 then return error(1, "std.memory: too many assets") end if
  nameBytes = bytes(space.name)
  if len(nameBytes) == 0 or len(nameBytes) > 65535 then return error(1, "std.memory: invalid space name length") end if
  if count > 0 then
    for i = 0 to count - 1
      name = space.names.get(i)
      value = space.index.get(name)
      if not (value is Blob) then return saveGraph(space, path) end if
      if len(bytes(name)) > 65535 or value.size > MAX_SNAPSHOT_ASSET_BYTES then return error(1, "std.memory: asset exceeds snapshot limit") end if
    end for
  end if
  file = fileio.FileHandle.create(path)
  if typeof(file) == "error" then return file end if
  header = bytes(16, 0)
  copyBytes(header, 0, bytes("MLSPACE1"), 0, 8)
  by.writeU32LE(header, 8, count)
  by.writeU32LE(header, 12, len(nameBytes))
  position = 0
  result = try(file.writeAt(position, header, 0, len(header)))
  if typeof(result) == "error" then file.close(); return result end if
  position = position + len(header)
  result = try(file.writeAt(position, nameBytes, 0, len(nameBytes)))
  if typeof(result) == "error" then file.close(); return result end if
  position = position + len(nameBytes)
  if count > 0 then
  for i = 0 to count - 1
    name = space.names.get(i)
    blob = space.index.get(name)
    assetName = bytes(name)
    record = bytes(12, 0)
    by.writeU32LE(record, 0, len(assetName))
    by.writeU32LE(record, 4, blob.size & 0xFFFFFFFF)
    by.writeU32LE(record, 8, blob.size >> 32)
    result = try(file.writeAt(position, record, 0, 12))
    if typeof(result) == "error" then file.close(); return result end if
    position = position + 12
    result = try(file.writeAt(position, assetName, 0, len(assetName)))
    if typeof(result) == "error" then file.close(); return result end if
    position = position + len(assetName)
    offset = 0
    while offset < blob.size
      chunkSize = blob.size - offset
      if chunkSize > SNAPSHOT_CHUNK_BYTES then chunkSize = SNAPSHOT_CHUNK_BYTES end if
      chunk = blob.read(offset, chunkSize)
      if typeof(chunk) == "error" then file.close(); return chunk end if
      result = try(file.writeAt(position, chunk, 0, chunkSize))
      if typeof(result) == "error" then file.close(); return result end if
      position = position + chunkSize
      offset = offset + chunkSize
    end while
  end for
  end if
  closed = try(file.close())
  if typeof(closed) == "error" then return closed end if
  return position
end function

/// Restore a snapshot as a newly registered space.
/// Returns: The newly registered Space, or an I/O, format, allocation or duplicate-name error.
/// @param path Path to an MLSPACE1 or MLSPACE2 snapshot file.
function fromFile(path)
  file = fileio.FileHandle.openRead(path)
  if typeof(file) == "error" then return file end if
  total = try(file.size())
  if typeof(total) == "error" then file.close(); return total end if
  if total < 17 then file.close(); return error(1, "std.memory: truncated snapshot") end if
  header = bytes(16, 0)
  result = try(file.readExactAt(0, header, 0, 16))
  if typeof(result) == "error" then file.close(); return result end if
  if slice(header, 0, 8) == bytes("MLSPACE2") then file.close(); return fromGraphFile(path) end if
  if slice(header, 0, 8) != bytes("MLSPACE1") then file.close(); return error(1, "std.memory: unsupported snapshot") end if
  count = by.readU32LE(header, 8)
  nameLength = by.readU32LE(header, 12)
  if count > 1000000 or nameLength < 1 or nameLength > 65535 or nameLength > total - 16 then
    file.close()
    return error(1, "std.memory: invalid snapshot header")
  end if
  nameData = bytes(nameLength, 0)
  result = try(file.readExactAt(16, nameData, 0, nameLength))
  if typeof(result) == "error" then file.close(); return result end if
  name = try(by.decodeUtf8OrError(nameData))
  if typeof(name) == "error" then file.close(); return name end if
  space = try(Space.new(name))
  if typeof(space) == "error" then file.close(); return space end if
  position = 16 + nameLength
  if count > 0 then
  for i = 0 to count - 1
    if total - position < 12 then file.close(); space.close(); return error(1, "std.memory: truncated asset record") end if
    record = bytes(12, 0)
    result = try(file.readExactAt(position, record, 0, 12))
    if typeof(result) == "error" then file.close(); space.close(); return result end if
    position = position + 12
    assetNameLength = by.readU32LE(record, 0)
    payloadLow = by.readU32LE(record, 4)
    payloadHigh = by.readU32LE(record, 8)
    if assetNameLength < 1 or assetNameLength > 65535 or payloadHigh > 0 or payloadLow > MAX_SNAPSHOT_ASSET_BYTES or assetNameLength > total - position then
      file.close(); space.close(); return error(1, "std.memory: invalid asset record")
    end if
    assetNameData = bytes(assetNameLength, 0)
    result = try(file.readExactAt(position, assetNameData, 0, assetNameLength))
    if typeof(result) == "error" then file.close(); space.close(); return result end if
    position = position + assetNameLength
    assetName = try(by.decodeUtf8OrError(assetNameData))
    if typeof(assetName) == "error" then file.close(); space.close(); return assetName end if
    if payloadLow > total - position then file.close(); space.close(); return error(1, "std.memory: truncated asset") end if
    blob = try(_newBlob(space, assetName, payloadLow))
    if typeof(blob) == "error" then file.close(); space.close(); return blob end if
    offset = 0
    while offset < payloadLow
      chunkSize = payloadLow - offset
      if chunkSize > SNAPSHOT_CHUNK_BYTES then chunkSize = SNAPSHOT_CHUNK_BYTES end if
      chunk = bytes(chunkSize, 0)
      result = try(file.readExactAt(position, chunk, 0, chunkSize))
      if typeof(result) == "error" then file.close(); space.close(); return result end if
      _copy(blob.address + offset, chunk, chunkSize)
      position = position + chunkSize
      offset = offset + chunkSize
    end while
  end for
  end if
  file.close()
  if position != total then space.close(); return error(1, "std.memory: trailing snapshot data") end if
  return space
end function

/// Assigns an object-table index to an owned object encountered during snapshot traversal.
/// Returns: True if already present or newly indexed, or an ownership or object-limit error.
/// @internal
/// @param space Space whose objectInfo validates object ownership and payload kind.
/// @param raw Native object address to include.
/// @param ids Map from already visited addresses to object-table indices.
/// @param objects List receiving address, payload-length and kind records.
function _snapshotVisit(space, raw, ids, objects)
  if ids.has(raw) then return true end if
  info = space.objectInfo.get(raw)
  if typeof(info) != "int" then return error(1, "std.memory: graph contains an external pointer") end if
  if objects.len() >= 1000000 then return error(1, "std.memory: too many objects") end if
  storedKind = info & 255
  if storedKind == 13 then
    scratch = bytes(8, 0)
    if (_readU32At(raw, scratch) & 255) == 2 then storedKind = 2 end if
  end if
  ids.set(raw, objects.len())
  objects.add([raw, info >> 8, storedKind])
  return true
end function

/// Write names, object payloads and relocations without copying whole assets.
/// Returns: Number of bytes written, or an ownership, validation or I/O error.
/// @param space Open Space containing the graph roots and their owned objects.
/// @param path Destination MLSPACE2 snapshot file to create or replace.
function synchronized saveGraph(space, path)
  if not (space is Space) or space.closed then return error(1, "std.memory: space is closed") end if
  if typeof(path) != "string" or len(path) == 0 then return error(1, "std.memory: invalid path") end if
  count = space.names.len()
  nameBytes = bytes(space.name)
  if count > 1000000 or len(nameBytes) < 1 or len(nameBytes) > 65535 then return error(1, "std.memory: invalid snapshot dimensions") end if
  ids = hm.HashMap.new()
  objects = lists.List.new()
  scratch = bytes(8, 0)
  if count > 0 then
  for i = 0 to count - 1
    name = space.names.get(i)
    value = space.index.get(name)
    if len(bytes(name)) > 65535 then return error(1, "std.memory: asset name is too long") end if
    if not (value is Blob) then
      raw = nativeRawValue(value)
      if raw != 0 and (raw & 7) == 0 then
        result = try(_snapshotVisit(space, raw, ids, objects))
        if typeof(result) == "error" then return result end if
      end if
    end if
  end for
  end if
  cursor = 0
  while cursor < objects.len()
    obj = objects.get(cursor)
    raw = obj[0]
    payload = obj[1]
    kind = obj[2]
    if kind == 2 or kind == 5 or kind == 14 then
      fieldCount = (payload - 8) div 8
      if kind == 2 then fieldCount = _readU32At(raw + 4, scratch) end if
      if kind == 14 then
        fieldCount = 0
        while nativeBinaryRefOffset(nativeValueFromRaw(raw), fieldCount) >= 0
          fieldCount = fieldCount + 1
        end while
      end if
      if fieldCount > 0 then
      for i = 0 to fieldCount - 1
        fieldOffset = 8 + i * 8
        if kind == 14 then fieldOffset = 8 + nativeBinaryRefOffset(nativeValueFromRaw(raw), i) end if
        childRaw = _readPointerAt(raw + fieldOffset, scratch)
        if childRaw != 0 then
          result = try(_snapshotVisit(space, childRaw, ids, objects))
          if typeof(result) == "error" then return result end if
        end if
      end for
      end if
    end if
    cursor = cursor + 1
  end while
  file = fileio.FileHandle.create(path)
  if typeof(file) == "error" then return file end if
  header = bytes(20, 0)
  copyBytes(header, 0, bytes("MLSPACE2"), 0, 8)
  by.writeU32LE(header, 8, count)
  by.writeU32LE(header, 12, len(nameBytes))
  by.writeU32LE(header, 16, objects.len())
  position = 0
  result = try(file.writeAt(position, header, 0, 20))
  if typeof(result) == "error" then file.close(); return result end if
  position = position + 20
  result = try(file.writeAt(position, nameBytes, 0, len(nameBytes)))
  if typeof(result) == "error" then file.close(); return result end if
  position = position + len(nameBytes)
  if count > 0 then
  for i = 0 to count - 1
    name = space.names.get(i)
    nameData = bytes(name)
    value = space.index.get(name)
    record = bytes(16, 0)
    by.writeU32LE(record, 0, len(nameData))
    if value is Blob then
      by.writeU32LE(record, 4, 2)
      by.writeU32LE(record, 8, value.size)
    else
      raw = nativeRawValue(value)
      if raw != 0 and (raw & 7) == 0 then
        by.writeU32LE(record, 4, 1)
        by.writeU32LE(record, 8, ids.get(raw))
      else
        by.writeU32LE(record, 8, raw & 0xFFFFFFFF)
        high = raw >> 32
        if raw < 0 then high = 4294967295 end if
        by.writeU32LE(record, 12, high)
      end if
    end if
    result = try(file.writeAt(position, record, 0, 16))
    if typeof(result) == "error" then file.close(); return result end if
    position = position + 16
    result = try(file.writeAt(position, nameData, 0, len(nameData)))
    if typeof(result) == "error" then file.close(); return result end if
    position = position + len(nameData)
    if value is Blob then
      offset = 0
      while offset < value.size
        chunkSize = value.size - offset
        if chunkSize > SNAPSHOT_CHUNK_BYTES then chunkSize = SNAPSHOT_CHUNK_BYTES end if
        chunk = try(value.read(offset, chunkSize))
        if typeof(chunk) == "error" then file.close(); return chunk end if
        result = try(file.writeAt(position, chunk, 0, chunkSize))
        if typeof(result) == "error" then file.close(); return result end if
        position = position + chunkSize
        offset = offset + chunkSize
      end while
    end if
  end for
  end if
  if objects.len() > 0 then
  for i = 0 to objects.len() - 1
    obj = objects.get(i)
    raw = obj[0]
    payload = obj[1]
    kind = obj[2]
    relocs = lists.List.new()
    if kind == 2 or kind == 5 or kind == 14 then
      fieldCount = (payload - 8) div 8
      if kind == 2 then fieldCount = _readU32At(raw + 4, scratch) end if
      if kind == 14 then
        fieldCount = 0
        while nativeBinaryRefOffset(nativeValueFromRaw(raw), fieldCount) >= 0
          fieldCount = fieldCount + 1
        end while
      end if
      if fieldCount > 0 then
      for j = 0 to fieldCount - 1
        fieldOffset = 8 + j * 8
        if kind == 14 then fieldOffset = 8 + nativeBinaryRefOffset(nativeValueFromRaw(raw), j) end if
        childRaw = _readPointerAt(raw + fieldOffset, scratch)
        if childRaw != 0 then relocs.add([fieldOffset, ids.get(childRaw)]) end if
      end for
      end if
    end if
    record = bytes(12, 0)
    by.writeU32LE(record, 0, payload)
    by.writeU32LE(record, 4, kind)
    by.writeU32LE(record, 8, relocs.len())
    result = try(file.writeAt(position, record, 0, 12))
    if typeof(result) == "error" then file.close(); return result end if
    position = position + 12
    offset = 0
    relocIndex = 0
    while offset < payload
      chunkSize = payload - offset
      if chunkSize > SNAPSHOT_CHUNK_BYTES then chunkSize = SNAPSHOT_CHUNK_BYTES end if
      chunk = bytes(chunkSize, 0)
      _copyNative(nativeBytesPtr(chunk), raw + offset, chunkSize)
      while relocIndex < relocs.len() and relocs.get(relocIndex)[0] < offset + chunkSize
        localOffset = relocs.get(relocIndex)[0] - offset
        by.writeU32LE(chunk, localOffset, 0)
        by.writeU32LE(chunk, localOffset + 4, 0)
        relocIndex = relocIndex + 1
      end while
      result = try(file.writeAt(position, chunk, 0, chunkSize))
      if typeof(result) == "error" then file.close(); return result end if
      position = position + chunkSize
      offset = offset + chunkSize
    end while
    if relocs.len() > 0 then
      for j = 0 to relocs.len() - 1
        entry = relocs.get(j)
        record = bytes(8, 0)
        by.writeU32LE(record, 0, entry[0])
        by.writeU32LE(record, 4, entry[1])
        result = try(file.writeAt(position, record, 0, 8))
        if typeof(result) == "error" then file.close(); return result end if
        position = position + 8
      end for
    end if
  end for
  end if
  closed = try(file.close())
  if typeof(closed) == "error" then return closed end if
  return position
end function

/// Restore MLSPACE2 records and patch every managed reference after loading.
/// Returns: A newly registered Space with restored references, or an I/O, validation or allocation error.
/// @param path Path to a complete MLSPACE2 graph snapshot.
function fromGraphFile(path)
  file = fileio.FileHandle.openRead(path)
  if typeof(file) == "error" then return file end if
  total = try(file.size())
  if typeof(total) == "error" then file.close(); return total end if
  if total < 21 then file.close(); return error(1, "std.memory: truncated graph snapshot") end if
  header = bytes(20, 0)
  result = try(file.readExactAt(0, header, 0, 20))
  if typeof(result) == "error" then file.close(); return result end if
  if slice(header, 0, 8) != bytes("MLSPACE2") then file.close(); return error(1, "std.memory: unsupported graph snapshot") end if
  rootCount = by.readU32LE(header, 8)
  nameLength = by.readU32LE(header, 12)
  objectCount = by.readU32LE(header, 16)
  if rootCount > 1000000 or objectCount > 1000000 or nameLength < 1 or nameLength > 65535 or nameLength > total - 20 then
    file.close(); return error(1, "std.memory: invalid graph snapshot header")
  end if
  nameData = bytes(nameLength, 0)
  result = try(file.readExactAt(20, nameData, 0, nameLength))
  if typeof(result) == "error" then file.close(); return result end if
  name = try(by.decodeUtf8OrError(nameData))
  if typeof(name) == "error" then file.close(); return name end if
  space = try(Space.new(name))
  if typeof(space) == "error" then file.close(); return space end if
  position = 20 + nameLength
  roots = lists.List.new()
  seen = hm.HashMap.new()
  if rootCount > 0 then
  for i = 0 to rootCount - 1
    if total - position < 16 then file.close(); space.close(); return error(1, "std.memory: truncated root record") end if
    record = bytes(16, 0)
    result = try(file.readExactAt(position, record, 0, 16))
    if typeof(result) == "error" then file.close(); space.close(); return result end if
    position = position + 16
    assetNameLength = by.readU32LE(record, 0)
    rootType = by.readU32LE(record, 4)
    dataLow = by.readU32LE(record, 8)
    dataHigh = by.readU32LE(record, 12)
    if assetNameLength < 1 or assetNameLength > 65535 or assetNameLength > total - position then
      file.close(); space.close(); return error(1, "std.memory: invalid root name")
    end if
    assetNameData = bytes(assetNameLength, 0)
    result = try(file.readExactAt(position, assetNameData, 0, assetNameLength))
    if typeof(result) == "error" then file.close(); space.close(); return result end if
    position = position + assetNameLength
    assetName = try(by.decodeUtf8OrError(assetNameData))
    if typeof(assetName) == "error" then file.close(); space.close(); return assetName end if
    if seen.has(assetName) then file.close(); space.close(); return error(1, "std.memory: duplicate root name") end if
    seen.set(assetName, true)
    if rootType == 2 then
      if dataHigh != 0 or dataLow > MAX_SNAPSHOT_ASSET_BYTES or dataLow > total - position then
        file.close(); space.close(); return error(1, "std.memory: invalid blob length")
      end if
      address = _take(space, dataLow)
      if dataLow > 0 and address == 0 then file.close(); space.close(); return error(1, "std.memory: allocation failed") end if
      offset = 0
      while offset < dataLow
        chunkSize = dataLow - offset
        if chunkSize > SNAPSHOT_CHUNK_BYTES then chunkSize = SNAPSHOT_CHUNK_BYTES end if
        chunk = bytes(chunkSize, 0)
        result = try(file.readExactAt(position, chunk, 0, chunkSize))
        if typeof(result) == "error" then file.close(); space.close(); return result end if
        _copy(address + offset, chunk, chunkSize)
        position = position + chunkSize
        offset = offset + chunkSize
      end while
      roots.add([assetName, 2, Blob(space, address, dataLow)])
    else
      if rootType == 1 then
        if dataHigh != 0 or dataLow >= objectCount then file.close(); space.close(); return error(1, "std.memory: invalid object root") end if
        roots.add([assetName, 1, dataLow])
      else
        if rootType != 0 then file.close(); space.close(); return error(1, "std.memory: invalid root type") end if
        if dataHigh >= 2147483648 then dataHigh = dataHigh - 4294967296 end if
        raw = dataLow + dataHigh * 4294967296
        if raw == 0 or (raw & 7) == 0 then file.close(); space.close(); return error(1, "std.memory: invalid immediate root") end if
        roots.add([assetName, 0, raw])
      end if
    end if
  end for
  end if
  objects = lists.List.new()
  relocationSets = lists.List.new()
  scratch = bytes(8, 0)
  if objectCount > 0 then
  for i = 0 to objectCount - 1
    if total - position < 12 then file.close(); space.close(); return error(1, "std.memory: truncated object record") end if
    record = bytes(12, 0)
    result = try(file.readExactAt(position, record, 0, 12))
    if typeof(result) == "error" then file.close(); space.close(); return result end if
    position = position + 12
    payload = by.readU32LE(record, 0)
    kind = by.readU32LE(record, 4)
    relocationCount = by.readU32LE(record, 8)
    if payload < 8 or payload > MAX_SNAPSHOT_ASSET_BYTES - 8 or payload > total - position or relocationCount > payload div 8 then
      file.close(); space.close(); return error(1, "std.memory: invalid object dimensions")
    end if
    if kind != 1 and kind != 2 and kind != 4 and kind != 5 and kind != 10 and kind != 13 and kind != 14 then
      file.close(); space.close(); return error(1, "std.memory: invalid object kind")
    end if
    if kind != 2 and kind != 5 and kind != 14 and relocationCount != 0 then file.close(); space.close(); return error(1, "std.memory: unexpected relocation") end if
    allocationSize = ((payload + 15) div 8) * 8
    address = _take(space, allocationSize)
    if address == 0 then file.close(); space.close(); return error(1, "std.memory: allocation failed") end if
    _writePointerAt(address, allocationSize, scratch)
    raw = address + 8
    offset = 0
    while offset < payload
      chunkSize = payload - offset
      if chunkSize > SNAPSHOT_CHUNK_BYTES then chunkSize = SNAPSHOT_CHUNK_BYTES end if
      chunk = bytes(chunkSize, 0)
      result = try(file.readExactAt(position, chunk, 0, chunkSize))
      if typeof(result) == "error" then file.close(); space.close(); return result end if
      _copy(raw + offset, chunk, chunkSize)
      position = position + chunkSize
      offset = offset + chunkSize
    end while
    actualKind = kind
    if kind == 14 then actualKind = 5 end if
    if (_readU32At(raw, scratch) & 255) != actualKind then file.close(); space.close(); return error(1, "std.memory: mismatched object kind") end if
    if kind == 14 and (not nativeIsBinaryStruct(nativeValueFromRaw(raw)) or payload != ((nativeBinarySize(nativeValueFromRaw(raw)) + 15) div 8) * 8) then
      file.close(); space.close(); return error(1, "std.memory: incompatible binary struct")
    end if
    if kind == 1 and payload != 9 + _readU32At(raw + 4, scratch) then file.close(); space.close(); return error(1, "std.memory: invalid string object") end if
    if kind == 10 and payload != 8 + _readU32At(raw + 4, scratch) then file.close(); space.close(); return error(1, "std.memory: invalid bytes object") end if
    if (kind == 2 or kind == 13) and (payload - 8) div 8 != _readU32At(raw + 4, scratch) then file.close(); space.close(); return error(1, "std.memory: invalid array object") end if
    if kind == 4 and payload != 16 then file.close(); space.close(); return error(1, "std.memory: invalid float object") end if
    if kind == 5 and (payload < 8 or (payload & 7) != 0) then file.close(); space.close(); return error(1, "std.memory: invalid struct object") end if
    if kind == 2 or kind == 5 or kind == 14 then
      fieldCount = (payload - 8) div 8
      if kind == 2 then fieldCount = _readU32At(raw + 4, scratch) end if
      if kind == 14 then
        fieldCount = 0
        while nativeBinaryRefOffset(nativeValueFromRaw(raw), fieldCount) >= 0
          fieldCount = fieldCount + 1
        end while
      end if
      if fieldCount > 0 then
      for j = 0 to fieldCount - 1
        fieldOffset = 8 + j * 8
        if kind == 14 then fieldOffset = 8 + nativeBinaryRefOffset(nativeValueFromRaw(raw), j) end if
        if _readPointerAt(raw + fieldOffset, scratch) != 0 then file.close(); space.close(); return error(1, "std.memory: unrelocated pointer") end if
      end for
      end if
    end if
    if relocationCount * 8 > total - position then file.close(); space.close(); return error(1, "std.memory: truncated relocation table") end if
    relocs = lists.List.new()
    previousOffset = -1
    if relocationCount > 0 then
      for j = 0 to relocationCount - 1
        record = bytes(8, 0)
        result = try(file.readExactAt(position, record, 0, 8))
        if typeof(result) == "error" then file.close(); space.close(); return result end if
        position = position + 8
        fieldOffset = by.readU32LE(record, 0)
        targetId = by.readU32LE(record, 4)
        if fieldOffset < 8 or fieldOffset + 8 > payload or ((fieldOffset - 8) & 7) != 0 or fieldOffset <= previousOffset or targetId >= objectCount then
          file.close(); space.close(); return error(1, "std.memory: invalid relocation")
        end if
        if kind == 14 then
          foundRef = false
          refIndex = 0
          refOffset = nativeBinaryRefOffset(nativeValueFromRaw(raw), refIndex)
          while refOffset >= 0
            if fieldOffset == 8 + refOffset then foundRef = true end if
            refIndex = refIndex + 1
            refOffset = nativeBinaryRefOffset(nativeValueFromRaw(raw), refIndex)
          end while
          if not foundRef then file.close(); space.close(); return error(1, "std.memory: invalid binary relocation") end if
        end if
        previousOffset = fieldOffset
        relocs.add([fieldOffset, targetId])
      end for
    end if
    objects.add([raw, payload, kind])
    relocationSets.add(relocs)
    space.objectInfo.set(raw, (payload << 8) | kind)
  end for
  end if
  if position != total then file.close(); space.close(); return error(1, "std.memory: trailing snapshot data") end if
  if objects.len() > 0 then
  for i = 0 to objects.len() - 1
    raw = objects.get(i)[0]
    relocs = relocationSets.get(i)
    if relocs.len() > 0 then
      for j = 0 to relocs.len() - 1
        entry = relocs.get(j)
        _writePointerAt(raw + entry[0], objects.get(entry[1])[0], scratch)
      end for
    end if
  end for
  end if
  if roots.len() > 0 then
  for i = 0 to roots.len() - 1
    root = roots.get(i)
    value = void
    if root[1] == 2 then value = root[2] end if
    if root[1] == 1 then value = nativeValueFromRaw(objects.get(root[2])[0]) end if
    if root[1] == 0 then value = nativeValueFromRaw(root[2]) end if
    space.index.set(root[0], value)
    space.names.add(root[0])
  end for
  end if
  file.close()
  return space
end function

/// Copy a native byte range into newly allocated MiniLang bytes.
/// The result never aliases the native region; invalid arguments yield
/// `error(1604, ...)` instead of a partial copy.
/// @param address Native source address.
/// @param count Byte count to read.
function readNative(address, count)
  if typeof(count) != "int" then
    return error(1604, "readNative expects an integer byte count")
  end if
  if count < 0 or count > 2147483647 then
    return error(1604, "Invalid native input buffer")
  end if
  if count > 0 and (typeof(address) != "int" or address == 0) then
    return error(1604, "Invalid native input buffer")
  end if
  result = bytes(count)
  if count > 0 then
    _copyNative(nativeBytesPtr(result), address, count)
  end if
  return result
end function

/// Copy MiniLang bytes into a native region.
/// Returns the number of bytes written; invalid arguments yield
/// `error(1604, ...)` before any native write.
/// @param address Native destination address.
/// @param value Bytes to write.
function writeNative(address, value)
  if typeof(value) != "bytes" then
    return error(1604, "writeNative expects bytes")
  end if
  count = len(value)
  if count > 0 and (typeof(address) != "int" or address == 0) then
    return error(1604, "Invalid native output buffer")
  end if
  if count > 0 then
    _copyNative(address, nativeBytesPtr(value), count)
  end if
  return count
end function
