# `std.io.buffered.Reader`

[Home](README.md) · [Source file](File-std-io-buffered-ml-1091724606.md)

<a id="struct-struct-std-io-buffered-reader-struct-reader-std-io-buffered-ml-670432068"></a>
## Reader

```ml
struct Reader
```

An owned file and reusable buffer for sequential reads.


Source: `std/io/buffered.ml:10`

## Members

<a id="field-field-std-io-buffered-reader-buffer-buffer-std-io-buffered-ml-834621061"></a>
### buffer

```ml
buffer
```

Reusable buffer for the next chunk.


Source: `std/io/buffered.ml:14`

<a id="method-method-std-io-buffered-reader-close-function-close-std-io-buffered-ml-645111445"></a>
### close

```ml
function close()
```

Close the file owned by the reader. Repeated calls are harmless.


Source: `std/io/buffered.ml:103`

<a id="field-field-std-io-buffered-reader-endposition-endposition-std-io-buffered-ml-1303198565"></a>
### endPosition

```ml
endPosition
```

Index after the last valid buffered byte.


Source: `std/io/buffered.ml:20`

<a id="field-field-std-io-buffered-reader-fileoffset-fileoffset-std-io-buffered-ml-663615083"></a>
### fileOffset

```ml
fileOffset
```

Next file offset to fetch from.


Source: `std/io/buffered.ml:16`

<a id="field-field-std-io-buffered-reader-position-position-std-io-buffered-ml-405762879"></a>
### position

```ml
position
```

Index of the first unread byte in the buffer.


Source: `std/io/buffered.ml:18`

<a id="method-method-std-io-buffered-reader-readinto-function-readinto-destination-offset-count-std-io-buffered-ml-1726943907"></a>
### readInto

```ml
function readInto(destination, offset, count)
```

Read up to count bytes, returning the number of bytes read.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `destination` | `dynamic` | — | Caller-provided byte buffer. |
| `offset` | `dynamic` | — | First destination byte to overwrite. |
| `count` | `dynamic` | — | Maximum number of bytes requested. |


Source: `std/io/buffered.ml:26`

<a id="method-method-std-io-buffered-reader-readline-function-readline-maximumbytes-std-io-buffered-ml-1372635464"></a>
### readLine

```ml
function readLine(maximumBytes)
```

Read a UTF-8 line, removing LF or CRLF. Return void at EOF. A line exceeding the limit can be retried with a larger limit.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `maximumBytes` | `dynamic` | — | Limit on bytes before LF, including an optional CR. |


Source: `std/io/buffered.ml:47`

<a id="method-method-std-io-buffered-reader-readlinebytes-function-readlinebytes-maximumbytes-std-io-buffered-ml-1418553178"></a>
### readLineBytes

```ml
function readLineBytes(maximumBytes)
```

Read a line as bytes, removing LF or CRLF. Return void at EOF.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `maximumBytes` | `dynamic` | — | Limit on bytes before LF, including an optional CR. |


Source: `std/io/buffered.ml:55`

<a id="field-field-std-io-buffered-reader-source-source-std-io-buffered-ml-280362479"></a>
### source

```ml
source
```

File opened by openRead.


Source: `std/io/buffered.ml:12`
