/*
   Copyright 2026 Nils Kopal

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

//! Provides the std ds hashmap package.

package std.ds.hashmap

// ------------------------------------------------------------
// std.ds.hashmap
// Open-addressing hash map (linear probing).
//
// Supported key types:
// - int
// - bytes
// - string
//
// Semantics:
// - get(k) returns `void` if not found or on type errors.
// - set/remove return true/false.
// ------------------------------------------------------------

/// Allocates an array of length n filled with `fill`
/// @internal
function _allocArray(n, fill)
  if typeof(n) != "int" then
    return
  end if
  if n <= 0 then
    return []
  end if
  return array(n, fill)
end function

/// Returns the next power-of-two capacity (minimum 16).
/// @internal
function _nextPow2(n)
  if typeof(n) != "int" then
    return 16
  end if
  if n <= 16 then
    return 16
  end if
  c = 16
  while c < n
    c = c << 1
  end while
  return c
end function

/// Mixes an integer into a 32-bit hash value.
/// @internal
function _mix32(x)
  // 32-bit finalizer (Murmur-style), masked to u32.
  // Fold the high payload bits before reducing to a 32-bit hash.
  // Otherwise keys separated by 2^32 have identical probe sequences.
  h = (x ^ (x >> 32)) & 0xFFFFFFFF
  h = h ^(h >> 16)
  h =(h * 0x7feb352d) & 0xFFFFFFFF
  h = h ^(h >> 15)
  h =(h * 0x846ca68b) & 0xFFFFFFFF
  h = h ^(h >> 16)
  return h & 0xFFFFFFFF
end function

/// Hashes a supported key type (int|bytes|string).
/// @internal
function _hashKey(k)
  t = typeof(k)
  if t == "int" then
    return _mix32(k)
  end if
  if t == "bytes" then
    return bytesHash(k)
  end if
  if t == "string" then
    return stringHash(k)
  end if
  return
end function

/// Finds a slot index for lookup/insert.
/// @internal
function _findSlot(keys, states, cap, key, forInsert)
  // states: 0=empty, 1=used, 2=tomb
  h = _hashKey(key)
  if typeof(h) == "void" then
    return -1
  end if

  mask = cap - 1
  idx = h & mask

  firstTomb = -1
  i = 0
  while i < cap
    st = states[idx]
    if st == 0 then
      if forInsert then
        if firstTomb >= 0 then
          return firstTomb
        end if
        return idx
      end if
      return -1
    end if

    if st == 1 then
      if keys[idx] == key then
        return idx
      end if
    else
      // tomb
      if forInsert and firstTomb < 0 then
        firstTomb = idx
      end if
    end if

    idx =(idx + 1) & mask
    i = i + 1
  end while

  if forInsert and firstTomb >= 0 then
    return firstTomb
  end if
  return -1
end function

/// Detached key/value pair returned by entry-oriented operations.
struct Entry
  /// Key associated with `Entry`.
  key
  /// Value associated with `Entry`.
  value
end struct

/// Open-addressing map with deterministic hashing for supported key types.
struct HashMap
  /// Allocated capacity of `HashMap`.
  cap
  /// Current logical size of `HashMap`.
  size
  /// Deleted slots retained for probing until a same-size rebuild.
  tombstones
  /// Keys associated with `HashMap`.
  keys
  /// Values associated with `HashMap`.
  values
  /// States associated with `HashMap`.
  states

  /// Creates a new empty hash map.
  static function new()
  return HashMap.withCapacity(16)
end function

/// Creates a hash map with at least `minCap` capacity.
/// @param minCap Value supplied for `minCap`.
static function withCapacity(minCap)
c = _nextPow2(minCap)
k = _allocArray(c, 0)
v = _allocArray(c, 0)
s = _allocArray(c, 0)
return HashMap(c, 0, 0, k, v, s)
end function

/// Returns number of entries.
function count()
  return this.size
end function

/// Checks whether map is empty.
function isEmpty()
  return this.size == 0
end function

/// Removes all entries (keeps capacity).
function clear()
  // keep capacity, reset arrays
  this.keys = _allocArray(this.cap, 0)
  this.values = _allocArray(this.cap, 0)
  this.states = _allocArray(this.cap, 0)
  this.size = 0
  this.tombstones = 0
end function

/// Checks whether inserting one element would exceed load factor.
/// @internal
function _maybeGrow()
  // Grow at ~0.7 load factor
  return (this.size + 1) * 10 >= this.cap * 7
end function

/// Rehashes entries into a new table size.
/// @internal
function _rehash(newCap)
  c2 = _nextPow2(newCap)
  nk = _allocArray(c2, 0)
  nv = _allocArray(c2, 0)
  ns = _allocArray(c2, 0)

  for i = 0 to(this.cap - 1)
    if this.states[i] == 1 then
      key = this.keys[i]
      val = this.values[i]
      idx = _findSlot(nk, ns, c2, key, true)
      nk[idx] = key
      nv[idx] = val
      ns[idx] = 1
    end if
  end for

  this.cap = c2
  this.keys = nk
  this.values = nv
  this.states = ns
  this.tombstones = 0
end function

/// Inserts or updates a key/value pair.
/// @param key Value supplied for `key`.
/// @param value Value to process.
function set(key, value)
  kt = typeof(key)
  if kt != "int" and kt != "bytes" and kt != "string" then
    return false
  end if

  idx = _findSlot(this.keys, this.states, this.cap, key, true)
  if idx < 0 then
    return false
  end if
  if this.states[idx] == 1 then
    this.values[idx] = value
    return true
  end if

  // Keep rebuilds above the growth threshold so churn at a high live load
  // can accumulate tombstones between rebuilds.
  occupiedLimitReached = (this.size + this.tombstones + 1) * 20 >= this.cap * 17
  if this._maybeGrow() then
    this._rehash(this.cap << 1)
    idx = _findSlot(this.keys, this.states, this.cap, key, true)
  else if this.tombstones * 2 >= this.cap or occupiedLimitReached then
    this._rehash(this.cap)
    idx = _findSlot(this.keys, this.states, this.cap, key, true)
  end if
  if idx < 0 then return false end if

  if this.states[idx] != 1 then
    if this.states[idx] == 2 then this.tombstones = this.tombstones - 1 end if
    this.size = this.size + 1
    this.keys[idx] = key
    this.states[idx] = 1
  end if
  this.values[idx] = value
  return true
end function

/// Checks if a key exists.
/// @param key Value supplied for `key`.
function has(key)
  kt = typeof(key)
  if kt != "int" and kt != "bytes" and kt != "string" then
    return false
  end if
  idx = _findSlot(this.keys, this.states, this.cap, key, false)
  return idx >= 0
end function

/// Gets value by key.
/// @param key Value supplied for `key`.
function get(key)
  kt = typeof(key)
  if kt != "int" and kt != "bytes" and kt != "string" then
    return
  end if
  idx = _findSlot(this.keys, this.states, this.cap, key, false)
  if idx < 0 then
    return
  end if
  return this.values[idx]
end function

/// Gets value by key or returns fallback.
/// @param key Value supplied for `key`.
/// @param fallback Value supplied for `fallback`.
function getOr(key, fallback)
  v = this.get(key)
  if typeof(v) == "void" then
    return fallback
  end if
  return v
end function

/// Removes a key from the map.
/// @param key Value supplied for `key`.
function remove(key)
  kt = typeof(key)
  if kt != "int" and kt != "bytes" and kt != "string" then
    return false
  end if
  idx = _findSlot(this.keys, this.states, this.cap, key, false)
  if idx < 0 then
    return false
  end if

  this.states[idx] = 2
  this.keys[idx] = 0
  this.values[idx] = 0
  this.size = this.size - 1
  this.tombstones = this.tombstones + 1
  return true
end function

/// Alias for remove(key) to match common naming in the stdlib/tests.
/// @param key Value supplied for `key`.
function delete(key)
  return this.remove(key)
end function

/// Returns all keys (order unspecified).
function keysArray()
  output = array(this.size)
  oi = 0
  for i = 0 to(this.cap - 1)
    if this.states[i] == 1 then
      output[oi] = this.keys[i]
      oi = oi + 1
    end if
  end for
  return output
end function

/// Returns all values (order unspecified).
function valuesArray()
  output = array(this.size)
  oi = 0
  for i = 0 to(this.cap - 1)
    if this.states[i] == 1 then
      output[oi] = this.values[i]
      oi = oi + 1
    end if
  end for
  return output
end function

/// Returns all entries (order unspecified).
function entriesArray()
  output = array(this.size)
  oi = 0
  for i = 0 to(this.cap - 1)
    if this.states[i] == 1 then
      output[oi] = Entry(this.keys[i], this.values[i])
      oi = oi + 1
    end if
  end for
  return output
end function
end struct
