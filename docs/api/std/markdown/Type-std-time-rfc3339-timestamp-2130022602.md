# `std.time.rfc3339.Timestamp`

[Home](README.md) · [Source file](File-std-time-rfc3339-ml-63079257.md)

<a id="struct-struct-std-time-rfc3339-timestamp-struct-timestamp-std-time-rfc3339-ml-725183576"></a>
## Timestamp

```ml
struct Timestamp
```

Civil time and its UTC offset.


Source: `std/time/rfc3339.ml:12`

## Members

<a id="field-field-std-time-rfc3339-timestamp-localtime-localtime-std-time-rfc3339-ml-941132204"></a>
### localTime

```ml
localTime
```

DateTime in the supplied offset.


Source: `std/time/rfc3339.ml:14`

<a id="field-field-std-time-rfc3339-timestamp-offsetknown-offsetknown-std-time-rfc3339-ml-81788004"></a>
### offsetKnown

```ml
offsetKnown
```

False for the RFC 3339 unknown-local-offset marker -00:00.


Source: `std/time/rfc3339.ml:18`

<a id="field-field-std-time-rfc3339-timestamp-offsetminutes-offsetminutes-std-time-rfc3339-ml-445780564"></a>
### offsetMinutes

```ml
offsetMinutes
```

Signed minutes east of UTC.


Source: `std/time/rfc3339.ml:16`

<a id="method-method-std-time-rfc3339-timestamp-tostring-function-tostring-std-time-rfc3339-ml-860352000"></a>
### toString

```ml
function toString()
```

Format the timestamp using milliseconds and an explicit offset.


Source: `std/time/rfc3339.ml:28`

<a id="method-method-std-time-rfc3339-timestamp-unixmillis-function-unixmillis-std-time-rfc3339-ml-1102000820"></a>
### unixMillis

```ml
function unixMillis()
```

Return the corresponding Unix milliseconds.


Source: `std/time/rfc3339.ml:21`
