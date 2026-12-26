# `std.process._child.ChildProcess`

[Home](README.md) · [Source file](File-std-process-child-ml-418936907.md)

<a id="struct-struct-std-process-child-childprocess-struct-childprocess-std-process-child-ml-734961884"></a>
## ChildProcess

```ml
struct ChildProcess
```

An owned process with independent stdout and stderr pipes.


Source: `std/process/_child.ml:13`

## Members

<a id="method-method-std-process-child-childprocess-close-function-close-std-process-child-ml-1777373769"></a>
### close

```ml
function close()
```

Terminate a still-running child and release all native resources. Repeated calls are harmless.


Source: `std/process/_child.ml:84`

<a id="field-field-std-process-child-childprocess-closed-closed-std-process-child-ml-1558750189"></a>
### closed

```ml
closed
```

Whether this object has released native resources.


Source: `std/process/_child.ml:23`

<a id="field-field-std-process-child-childprocess-exitcode-exitcode-std-process-child-ml-2078466231"></a>
### exitCode

```ml
exitCode
```

Cached exit code, or void until reaped.


Source: `std/process/_child.ml:21`

<a id="field-field-std-process-child-childprocess-handle-handle-std-process-child-ml-732522589"></a>
### handle

```ml
handle
```

Native process handle or PID.


Source: `std/process/_child.ml:15`

<a id="method-method-std-process-child-childprocess-readstderr-function-readstderr-maximumbytes-std-process-child-ml-980933778"></a>
### readStderr

```ml
function readStderr(maximumBytes)
```

Read available stderr bytes, void if none are ready, or empty bytes at EOF.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `maximumBytes` | `dynamic` | — | Maximum number of bytes to return. |


Source: `std/process/_child.ml:61`

<a id="method-method-std-process-child-childprocess-readstdout-function-readstdout-maximumbytes-std-process-child-ml-2141808338"></a>
### readStdout

```ml
function readStdout(maximumBytes)
```

Read available stdout bytes, void if none are ready, or empty bytes at EOF.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `maximumBytes` | `dynamic` | — | Maximum number of bytes to return. |


Source: `std/process/_child.ml:54`

<a id="method-method-std-process-child-childprocess-status-function-status-std-process-child-ml-1180374005"></a>
### status

```ml
function status()
```

Return the exit code or void while the child is still running.


Source: `std/process/_child.ml:26`

<a id="field-field-std-process-child-childprocess-stderrpipe-stderrpipe-std-process-child-ml-2095695357"></a>
### stderrPipe

```ml
stderrPipe
```

Parent endpoint of stderr.


Source: `std/process/_child.ml:19`

<a id="field-field-std-process-child-childprocess-stdoutpipe-stdoutpipe-std-process-child-ml-864840167"></a>
### stdoutPipe

```ml
stdoutPipe
```

Parent endpoint of stdout.


Source: `std/process/_child.ml:17`

<a id="method-method-std-process-child-childprocess-terminate-function-terminate-std-process-child-ml-1900694511"></a>
### terminate

```ml
function terminate()
```

Terminate the direct child and wait for it to exit.


Source: `std/process/_child.ml:67`

<a id="method-method-std-process-child-childprocess-wait-function-wait-milliseconds-std-process-child-ml-2093988043"></a>
### wait

```ml
function wait(milliseconds)
```

Wait for the exit code; return void when the timeout expires. Drain captured output while the child is running for commands with large output.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `milliseconds` | `dynamic` | — | Timeout in milliseconds, or -1 to wait indefinitely. |


Source: `std/process/_child.ml:36`
