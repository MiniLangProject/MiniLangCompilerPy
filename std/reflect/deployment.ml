// Copyright 2026 Nils Kopal. Licensed under the Apache License, Version 2.0.
//! Preflight native MiniLang module dependencies without mapping executable images.
package std.reflect.deployment

import std.ds.hashmap as maps
import std.ds.list as lists
import std.fs as fs
import std.path as paths
import std.reflect.discovery as discovery

/// Shared state for one dependency-graph traversal.
struct DependencyWalk
  /// Image target every candidate must match.
  target as string
  /// Runtime flags every candidate must match.
  runtimeFlags as int
  /// Search roots consulted for each dependency file.
  roots as array
  /// Manifests cached by absolute file path.
  byPath,
  /// Manifests cached by module identity.
  byIdentity,
  /// Identities on the current recursion branch.
  visiting,
  /// Resolved manifests in initialization order.
  ordered,
end struct

/// @internal
/// Build the shared preflight error for dependency inspection.
function _failed(message)
  return error(1661, message)
end function

/// @internal
/// Inspect or reuse the cached manifest for one candidate path.
function _manifest(walk, path)
  if walk.byPath.has(path) then return walk.byPath.get(path) end if
  candidate = discovery.inspectLibrary(path, walk.target)
  if candidate.runtimeFlags != walk.runtimeFlags then
    return _failed("MiniLang runtime flags differ for " + path)
  end if
  walk.byPath.set(path, candidate)
  return candidate
end function

/// @internal
/// Locate the dependency file in the requester directory or search roots.
function _resolve(walk, requester, dependency)
  for each directory in [paths.directoryName(requester.path)] + walk.roots
    candidatePath = paths.join(directory, dependency.fileName)
    if not fs.isFile(candidatePath) then continue end if

    // A higher-priority file with the wrong ABI is a deployment error.
    candidate = _manifest(walk, candidatePath)
    if candidate.moduleId != dependency.moduleId or
       candidate.abiFingerprint[0] != dependency.abiFingerprint[0] or
       candidate.abiFingerprint[1] != dependency.abiFingerprint[1] then
      return _failed("Incompatible MiniLang dependency " + candidatePath + " required by " + requester.path)
    end if
    return candidate
  end for
  return _failed("Missing MiniLang dependency " + dependency.fileName + " required by " + requester.path)
end function

/// @internal
/// Depth-first resolve one manifest and append it in initialization order.
function _visit(walk, candidate, depth)
  id = candidate.moduleId
  if walk.visiting.has(id) then return _failed("Cyclic MiniLang dependency at " + candidate.path) end if
  if walk.byIdentity.has(id) then
    if walk.byIdentity.get(id) != candidate.path then
      return _failed("Multiple files provide MiniLang module " + id)
    end if
    return
  end if
  if depth > 128 or walk.byIdentity.count() >= 4096 then
    return _failed("MiniLang dependency graph exceeds inspection limits")
  end if

  walk.byIdentity.set(id, candidate.path)
  walk.visiting.set(id, true)
  for each dependency in candidate.dependencyRequirements
    provider = _resolve(walk, candidate, dependency)
    _visit(walk, provider, depth + 1)
  end for
  walk.visiting.remove(id)
  walk.ordered.add(candidate)
end function

/// Read an entry and resolve its transitive dependencies in initialization order.
/// The requester's directory takes precedence over the supplied search roots.
/// The returned manifests are data for deployment diagnostics.
/// @param path Entry library file to plan from.
/// @param searchDirectories Additional directories searched for dependencies.
function planLibrary(path as string, searchDirectories as array = [])
  root = discovery.inspectLibrary(path)
  walk = DependencyWalk(root.target, root.runtimeFlags, searchDirectories,
    maps.HashMap.new(), maps.HashMap.new(), maps.HashMap.new(), lists.List.new())
  walk.byPath.set(path, root)
  _visit(walk, root, 0)
  return walk.ordered.toArray()
end function
