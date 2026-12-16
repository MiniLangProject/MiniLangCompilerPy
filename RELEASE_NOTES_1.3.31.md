# MiniLang 1.3.31

## Elliptic-curve standard library

The `std.math.ec` package supports general Weierstrass curves over prime,
binary and extension fields, with direct constructors for short Weierstrass,
Montgomery and twisted Edwards models. It includes point validation, group
arithmetic and signed scalar multiplication.

The `std.math.ec.curves` catalogue contains 81 named parameter sets.
Projective coordinates keep inversions out of the scalar loop. Large-prime
arithmetic uses the existing BigInteger Montgomery kernel. The generic
point arithmetic uses data-dependent timing.

See the [guide and benchmarks](https://github.com/MiniLangProject/MiniLangCompilerPy/blob/v1.3.31/docs/ELLIPTIC_CURVES.md)
for custom parameters, usage and the comparison with CrypTool 2.

## Downloads

The Python reference compiler is distributed as source with a SHA-256
sidecar. See the [matching native compiler release](https://github.com/MiniLangProject/MiniLangCompilerML/releases/tag/v1.3.31)
for Windows x64, Linux x64 and MinUX x64 packages.
