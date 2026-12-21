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

//! Provides the std sort package.

package std.sort

// -----------------------------------------------------------------------------
// std.sort
// -----------------------------------------------------------------------------
// Provides:
// - sort(arr)                : stable in-place sort, ascending
// - sortBy(arr, lessFn)      : stable in-place sort with custom comparator
// - sortFast(arr)            : faster in-place sort (not guaranteed stable)
// - sortFastBy(arr, lessFn)  : faster in-place sort with custom comparator
//
// lessFn(a, b) should return:
// - bool: true if a should come before b
// - int : negative if a < b, zero if equal, positive if a > b
//
// All sort functions return the (sorted) array, or void on invalid input.
// -----------------------------------------------------------------------------

/// Stable in-place sort using the default comparator (ascending).
/// @param arr Value supplied for `arr`.
function sort(arr)
  return sortBy(arr, void)
end function

/// Stable in-place sort with a custom comparator and O(n log n) comparisons.
/// @param arr Value supplied for `arr`.
/// @param lessFn Value supplied for `lessFn`.
function sortBy(arr, lessFn)
  if typeof(arr) != "array" then
    return
  end if

  n = len(arr)
  if n <= 1 then
    return arr
  end if

  // If caller didn't pass a function, fall back to default comparator.
  defaultMode = typeof(lessFn) != "function"
  if defaultMode then
    lessFn = __defaultLess
  end if

  if n <= 32 then
    if defaultMode then __insertionSortDefaultRange(arr, 0, n - 1) else __insertionSortRange(arr, 0, n - 1, lessFn) end if
    return arr
  end if

  if __isOrdered(arr, n, lessFn, defaultMode) then return arr end if

  // Alternate source and destination buffers to avoid copying after each pass.
  temporary = array(n)
  source = arr
  destination = temporary
  sourceIsOriginal = true
  width = 1
  while width < n
    base = 0
    while base < n
      middle = base + width
      if middle > n then middle = n end if
      finish = middle + width
      if finish > n then finish = n end if
      orderedRuns = middle == finish
      if not orderedRuns then
        if defaultMode then orderedRuns = not (source[middle] < source[middle - 1])
        else orderedRuns = not __less(source[middle], source[middle - 1], lessFn) end if
      end if
      if orderedRuns then
        copyArray(destination, base, source, base, finish - base)
        base = finish
        continue
      end if
      left = base
      right = middle
      output = base
      while left < middle and right < finish
        // Taking the left element on equality preserves original order.
        takeRight = false
        if defaultMode then takeRight = source[right] < source[left]
        else takeRight = __less(source[right], source[left], lessFn) end if
        if takeRight then
          destination[output] = source[right]
          right = right + 1
        else
          destination[output] = source[left]
          left = left + 1
        end if
        output = output + 1
      end while
      if left < middle then
        remaining = middle - left
        copyArray(destination, output, source, left, remaining)
        output = output + remaining
      end if
      if right < finish then
        remaining = finish - right
        copyArray(destination, output, source, right, remaining)
        output = output + remaining
      end if
      base = finish
    end while
    source = destination
    sourceIsOriginal = not sourceIsOriginal
    if sourceIsOriginal then destination = temporary else destination = arr end if
    width = width * 2
  end while
  if not sourceIsOriginal then
    copyArray(arr, 0, source, 0, n)
  end if
  return arr
end function

/// In-place sort using the default comparator (ascending) with O(n log n) worst-case time. Unstable.
/// @param arr Value supplied for `arr`.
function sortFast(arr)
  return sortFastBy(arr, void)
end function

/// In-place sort using quicksort with a heapsort fallback after the partition depth limit. Unstable.
/// @param arr Value supplied for `arr`.
/// @param lessFn Value supplied for `lessFn`.
function sortFastBy(arr, lessFn)
  if typeof(arr) != "array" then
    return
  end if

  n = len(arr)
  if n <= 1 then
    return arr
  end if

  defaultMode = typeof(lessFn) != "function"
  if defaultMode then
    lessFn = __defaultLess
  end if

  // Use insertion sort for small segments and stop partitioning if pivots
  // keep producing unbalanced ranges.
  SMALL = 16
  if n - 1 <= SMALL then
    if defaultMode then __insertionSortDefaultRange(arr, 0, n - 1) else __insertionSortRange(arr, 0, n - 1, lessFn) end if
    return arr
  end if
  depthLimit = 0
  remaining = n
  while remaining > 1
    depthLimit = depthLimit + 2
    remaining = remaining >> 1
  end while

  // Process the smaller partition in place and save only the larger one.
  // Each nested push halves the active range at least once.
  stackCapacity = depthLimit >> 1
  loStack = __allocArray(stackCapacity, 0)
  hiStack = __allocArray(stackCapacity, 0)
  depthStack = __allocArray(stackCapacity, 0)

  sp = 0
  lo = 0
  hi = n - 1
  depth = depthLimit
  p = 0
  while true
    while hi - lo > SMALL and depth > 0
      depth = depth - 1
      if defaultMode then p = __partitionDefault(arr, lo, hi) else p = __partition(arr, lo, hi, lessFn) end if
      if p - lo < hi - p + 1 then
        loStack[sp] = p
        hiStack[sp] = hi
        hi = p - 1
      else
        loStack[sp] = lo
        hiStack[sp] = p - 1
        lo = p
      end if
      depthStack[sp] = depth
      sp = sp + 1
    end while

    if hi - lo > SMALL then
      __heapSortRange(arr, lo, hi, lessFn)
    else if lo < hi then
      if defaultMode then __insertionSortDefaultRange(arr, lo, hi) else __insertionSortRange(arr, lo, hi, lessFn) end if
    end if
    if sp == 0 then break end if
    sp = sp - 1
    lo = loStack[sp]
    hi = hiStack[sp]
    depth = depthStack[sp]
  end while

  return arr
end function

/// Checks whether an array is sorted according to the given comparator.
/// @param arr Value supplied for `arr`.
/// @param lessFn Value supplied for `lessFn`.
function isSorted(arr, lessFn)
  if typeof(arr) != "array" then
    return false
  end if
  return __isOrdered(arr, len(arr), lessFn, typeof(lessFn) != "function")
end function

/// Test order without allocating a merge buffer.
/// @internal
function __isOrdered(arr, n, lessFn, defaultMode)
  i = 1
  while i < n
    if defaultMode then
      if arr[i] < arr[i - 1] then return false end if
    else
      if __less(arr[i], arr[i - 1], lessFn) then return false end if
    end if
    i = i + 1
  end while
  return true
end function

/// Internal helper: comparator adapter (bool|int -> bool).
/// @internal
function __less(a, b, lessFn)
  r = lessFn(a, b)
  if typeof(r) == "bool" then
    return r
  end if
  if typeof(r) == "int" then
    return r < 0
  end if
  // If comparator returned something unexpected, fall back to default.
  return __defaultLess(a, b)
end function

/// Internal helper: default comparator (ascending).
/// @internal
function __defaultLess(a, b)
  return a < b
end function

/// Internal helper: allocate an array of length n filled with 'fill'.
/// @internal
function __allocArray(n, fill)
  if typeof(n) != "int" then
    return
  end if
  if n < 0 then
    return
  end if
  return array(n, fill)
end function

/// Internal helper: swap two elements in an array.
/// @internal
function __swap(arr, i, j)
  tmp = arr[i]
  arr[i] = arr[j]
  arr[j] = tmp
end function

/// Internal helper: partition for quicksort (Hoare-style).
/// @internal
function __partition(arr, lo, hi, lessFn)
  // Middle pivot
  pivot = arr[lo + ((hi - lo) >> 1)]
  i = lo
  j = hi

  while i <= j
    while __less(arr[i], pivot, lessFn)
      i = i + 1
    end while

    while __less(pivot, arr[j], lessFn)
      j = j - 1
    end while

    if i <= j then
      __swap(arr, i, j)
      i = i + 1
      j = j - 1
    end if
  end while

  // i is the first index of the right partition
  return i
end function

/// Partition with the built-in ordering and no dynamic comparator call.
/// @internal
function __partitionDefault(arr, lo, hi)
  pivot = arr[lo + ((hi - lo) >> 1)]
  i = lo
  j = hi
  while i <= j
    while arr[i] < pivot
      i = i + 1
    end while
    while pivot < arr[j]
      j = j - 1
    end while
    if i <= j then
      __swap(arr, i, j)
      i = i + 1
      j = j - 1
    end if
  end while
  return i
end function

/// Restore the max-heap rooted at index within a zero-based heap of size count
/// stored in arr starting at offset.
/// @internal
function __siftDown(arr, offset, index, count, lessFn)
  value = arr[offset + index]
  child = index * 2 + 1
  while child < count
    right = child + 1
    if right < count and __less(arr[offset + child], arr[offset + right], lessFn) then
      child = right
    end if
    if not __less(value, arr[offset + child], lessFn) then break end if
    arr[offset + index] = arr[offset + child]
    index = child
    child = index * 2 + 1
  end while
  arr[offset + index] = value
end function

/// Sort an inclusive range in place when the quicksort depth limit is reached.
/// @internal
function __heapSortRange(arr, lo, hi, lessFn)
  count = hi - lo + 1
  index = (count >> 1) - 1
  while index >= 0
    __siftDown(arr, lo, index, count, lessFn)
    index = index - 1
  end while
  while count > 1
    count = count - 1
    __swap(arr, lo, lo + count)
    __siftDown(arr, lo, 0, count, lessFn)
  end while
end function

/// Internal helper: insertion sort for a slice [lo..hi].
/// @internal
function __insertionSortRange(arr, lo, hi, lessFn)
  i = lo + 1
  while i <= hi
    key = arr[i]
    j = i - 1

    while j >= lo and __less(key, arr[j], lessFn)
      arr[j + 1] = arr[j]
      j = j - 1
    end while

    arr[j + 1] = key
    i = i + 1
  end while
end function

/// Insertion sort with the built-in ordering.
/// @internal
function __insertionSortDefaultRange(arr, lo, hi)
  i = lo + 1
  while i <= hi
    key = arr[i]
    j = i - 1
    while j >= lo and key < arr[j]
      arr[j + 1] = arr[j]
      j = j - 1
    end while
    arr[j + 1] = key
    i = i + 1
  end while
end function

