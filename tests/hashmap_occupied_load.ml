import std.ds.hashmap as hashmap
import std.ds.concurrent_hashmap as concurrentMap

const BUCKETS = 1024
const CHURN = 4096

function churn(map, live, useIncrement)
  for i = 0 to live - 1
    if not map.set(i, i) then return false end if
  end for

  rebuilds = 0
  for i = live to live + CHURN - 1
    removed = i - live
    if not map.remove(removed) then return false end if
    tombstones = map.tombstones
    if useIncrement then
      if map.increment(i, i) != i then return false end if
    else
      if not map.set(i, i) then return false end if
    end if
    if map.tombstones == 0 and tombstones > 1 then rebuilds = rebuilds + 1 end if
    if len(map.states) != BUCKETS or map.tombstones + live >= BUCKETS then return false end if
    if map.has(removed) then return false end if
  end for

  // Near the live growth threshold, same-size cleanup must leave enough room
  // for subsequent insertions to amortize the rebuild cost.
  if rebuilds == 0 or rebuilds > 32 or map.count() != live then return false end if
  for i = CHURN to CHURN + live - 1
    if map.get(i) != i then return false end if
  end for
  return true
end function

function recoverSaturatedMap(map, useIncrement)
  live = 640
  for i = 0 to live - 1
    if not map.set(i, i) then return false end if
  end for
  // Model a fully occupied table retained from a version that only checked
  // the live count and tombstone count separately before insertion.
  for i = 0 to BUCKETS - 1
    if map.states[i] == 0 then map.states[i] = 2 end if
  end for
  map.tombstones = BUCKETS - live

  if useIncrement then
    if map.increment(-1, 17) != 17 then return false end if
  else
    if not map.set(-1, 17) then return false end if
  end if
  if len(map.states) != BUCKETS or map.tombstones != 0 then return false end if
  if map.count() != live + 1 or map.get(-1) != 17 or map.has(-2) then return false end if
  for i = 0 to live - 1
    if map.get(i) != i then return false end if
  end for
  return true
end function

function main(args)
  if not churn(hashmap.HashMap.withCapacity(BUCKETS), 640, false) then return 1 end if
  if not churn(hashmap.HashMap.withCapacity(BUCKETS), 716, false) then return 2 end if

  map = concurrentMap.ThreadSafeHashMap.withCapacity(BUCKETS)
  if not churn(map, 640, false) or not map.close() then return 3 end if
  map = concurrentMap.ThreadSafeHashMap.withCapacity(BUCKETS)
  if not churn(map, 716, true) then return 4 end if
  if map.increment(CHURN, 1) != CHURN + 1 or map.bucketCount != BUCKETS then return 5 end if
  if map.increment(CHURN + 716, 7) != 7 or map.bucketCount != BUCKETS * 2 then return 6 end if
  if map.count() != 717 or not map.close() then return 7 end if

  if not recoverSaturatedMap(hashmap.HashMap.withCapacity(BUCKETS), false) then return 8 end if
  map = concurrentMap.ThreadSafeHashMap.withCapacity(BUCKETS)
  if not recoverSaturatedMap(map, false) or not map.close() then return 9 end if
  map = concurrentMap.ThreadSafeHashMap.withCapacity(BUCKETS)
  if not recoverSaturatedMap(map, true) or not map.close() then return 10 end if

  print "[OK] hashmap occupied load under churn"
  return 0
end function
