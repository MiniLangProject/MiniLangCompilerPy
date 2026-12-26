# `std/process.ml`

[Home](README.md) · [Files](Files.md)

Provides the std process package.

Package: [`std.process`](Package-std-process-639159081.md)

Reachable from entry: **no**

## Imports

- `std/process/_child.ml` as `child` → [std/process/_child.ml](File-std-process-child-ml-418936907.md)

## Declarations

<a id="function-function-std-process-capture-function-capture-command-std-process-ml-214803535"></a>
### capture

```ml
function capture(command)
```

Run a shell command and capture stdout and stderr combined into one output string.  Large outputs are drained while the child writes, so more than a pipe buffer (e.g. 1 MiB) does not deadlock.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `command` | `dynamic` | — | Shell command line to execute. |


Source: `std/process.ml:326`

<a id="function-function-std-process-captureout-function-captureout-command-std-process-ml-1860266727"></a>
### captureOut

```ml
function captureOut(command)
```

Run a shell command and capture only stdout; stderr stays inherited. Large outputs are drained while the child writes, so more than a pipe buffer (e.g. 1 MiB) does not deadlock.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `command` | `dynamic` | — | Shell command line to execute. |


Source: `std/process.ml:334`

- [std.process.CaptureResult](Type-std-process-captureresult-2136360496.md) — struct
<a id="function-function-std-process-currentdirectory-function-currentdirectory-std-process-ml-1016102948"></a>
### currentDirectory

```ml
function currentDirectory()
```

Provide the current directory operation for this standard-library module.


Source: `std/process.ml:174`

<a id="function-function-std-process-environment-function-environment-name-std-process-ml-1459757785"></a>
### environment

```ml
function environment(name)
```

Return an environment value, or void when the variable is absent.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `dynamic` | — | Name of the requested item. |


Source: `std/process.ml:152`

<a id="function-function-std-process-exec-function-exec-command-std-process-ml-1396450935"></a>
### exec

```ml
function exec(command)
```

Run a shell command with inherited stdio and return its exit code. The command runs via cmd.exe /C on Windows and /bin/sh -c elsewhere.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `command` | `dynamic` | — | Shell command line to execute. |


Source: `std/process.ml:315`

<a id="function-function-std-process-executablepath-function-executablepath-std-process-ml-649110652"></a>
### executablePath

```ml
function executablePath()
```

Return the absolute path of the currently running native image.


Source: `std/process.ml:131`

<a id="function-function-std-process-id-function-id-std-process-ml-156871044"></a>
### id

```ml
function id()
```

Provide the id operation for this standard-library module.


Source: `std/process.ml:119`

<a id="constant-constant-std-process-max-environment-bytes-const-max-environment-bytes-1048576-std-process-ml-229265976"></a>
### MAX_ENVIRONMENT_BYTES

```ml
const MAX_ENVIRONMENT_BYTES = 1048576
```

Track the max environment bytes value used by this standard-library module.


Source: `std/process.ml:40`

<a id="constant-constant-std-process-max-path-bytes-const-max-path-bytes-32768-std-process-ml-1282008749"></a>
### MAX_PATH_BYTES

```ml
const MAX_PATH_BYTES = 32768
```

Track the max path bytes value used by this standard-library module.


Source: `std/process.ml:42`

<a id="constant-constant-std-process-process-err-const-process-err-261-std-process-ml-699786150"></a>
### PROCESS_ERR

```ml
const PROCESS_ERR = 261
```

Track the process err value used by this standard-library module.


Source: `std/process.ml:38`

<a id="function-function-std-process-setcurrentdirectory-function-setcurrentdirectory-path-std-process-ml-2023618091"></a>
### setCurrentDirectory

```ml
function setCurrentDirectory(path)
```

Updates set current directory.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `path` | `dynamic` | — | Path to operate on. |


Source: `std/process.ml:190`

<a id="function-function-std-process-spawn-function-spawn-executable-args-workingdirectory-void-std-process-ml-427673514"></a>
### spawn

```ml
function spawn(executable, args, workingDirectory = void)
```

Start an executable directly with separately captured stdout and stderr. The child inherits the environment and receives EOF on stdin.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `executable` | `dynamic` | — | Program path or executable name. |
| `args` | `dynamic` | — | String arguments excluding argv[0]. |
| `workingDirectory` | `dynamic` | <code>void</code> | Directory to start in, or void for the current directory. |


Source: `std/process.ml:20`

<a id="function-function-std-process-where-function-where-executable-std-process-ml-2018803326"></a>
### where

```ml
function where(executable)
```

Return the resolved path of an executable found on the PATH, or void when no such executable exists.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `executable` | `dynamic` | — | Name or path of the executable to resolve. |


Source: `std/process.ml:341`
