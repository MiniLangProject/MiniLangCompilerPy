# Elliptic curves in MiniLang

`std.math.ec` provides point validation, identity, equality, negation, addition,
subtraction, doubling and signed scalar multiplication over finite fields.
It uses the same MiniLang source in both compiler distributions.

## Named parameters

`std.math.ec.curves.names()` lists the available parameter sets. Each
`get(name)` returns a curve, its generator, the generator's order and the
cofactor. The catalogue covers the models and parameter-set names used by
CrypTool 2, using the published parameters for each name. It also includes
SEC and X9.62 binary curves, Brainpool curves, Curve448 and Ed448. Aliases
include `P-256`, `X25519` and `X448`. The latter two name curve parameters.
Their RFC 7748 byte operations have protocol-specific encoding and scalar
rules outside this group interface.

```minilang
import std.math.bigint as big;
import std.math.ec as ec;
import std.math.ec.curves as curves;

int main(dynamic args) {
    dynamic domain = curves.get("secp256k1");
    dynamic point = ec.multiply(domain.generator,2);
    dynamic xy = ec.coordinates(point);
    print(big.toDecimal(xy[0]));
    return 0;
}
```

The named parameters come from [SEC 2](https://www.secg.org/sec2-v2.pdf),
[RFC 5639](https://www.rfc-editor.org/rfc/rfc5639),
[RFC 7748](https://www.rfc-editor.org/rfc/rfc7748),
[RFC 4357](https://www.rfc-editor.org/rfc/rfc4357),
[RFC 7836](https://www.rfc-editor.org/rfc/rfc7836),
the ANSSI [FRP256v1 notice](https://www.legifrance.gouv.fr/affichTexte.do?cidTexte=JORFTEXT000024668816),
and the SEC, X9.62 and SM2 data exposed by OpenSSL `ecparam`.

## Custom fields and curves

`std.math.ec.field` supplies three field constructors.

- `prime(p)` accepts a MiniLang `int` or a `BigInt`. Supply a known prime at
  arbitrary precision. The constructor checks one-limb primes exactly.
- `binaryField(polynomial)` accepts the polynomial's coefficients as bits in
  a nonnegative `int` or `BigInt`. For example, `19` represents
  `x^4 + x + 1`. An irreducibility check runs when the field is constructed.
- `extension(base, coefficients)` takes a monic polynomial over another field.
  List the coefficients from the constant term through the leading one. For
  example, `extension(prime(3), [1, 0, 1])` constructs GF(9). Coordinates in
  such a field are arrays of coefficients in the same order. Towers of
  finite fields use nested arrays. The constructor checks irreducibility.

`weierstrass(field, a1, a2, a3, a4, a6)` represents the general equation
`y^2 + a1*x*y + a3*y = x^3 + a2*x^2 + a4*x + a6`. The discriminant must be
nonzero. This form applies in characteristics two and three as well. Typical
binary curves use coefficients `[1, a, 0, 0, b]`. The constructors
`shortWeierstrass(field, a, b)`, `montgomery(field, A, B)`, and
`twistedEdwards(field, a, d)` cover the common direct input forms.

Use `point(curve, x, y)` to validate input and `coordinates(point)` to obtain
canonical affine values. Prime-field coordinates are reduced modulo the
characteristic. Binary-field coordinates are polynomial bit masks.
`isIdentity(point)` works in every model. An Edwards curve can have points
outside its affine chart. Such points remain usable in group arithmetic, and
`weierstrassCoordinates` and `weierstrassPoint` expose their coordinates in
the underlying model.

## Arithmetic

Projective coordinates keep field inversions out of the scalar loop. Large
prime fields keep intermediate values in the bigint Montgomery domain.
Binary fields use carryless four-bit multiplication tables and direct
coefficient interleaving for squares. Scalar multiplication uses a sliding
window and normalizes its precomputed points with a single field inversion.
The generic group operations use data-dependent timing.

Run `tests/elliptic_curves.ml2` with either compiler to check custom curves,
invalid parameters, published parameter sets, and independent scalar vectors.
It also checks that every named generator is nonzero and that multiplying it
by its declared order gives the identity.

## Comparison with CrypTool 2

The following measurements use Windows x64 on an AMD Ryzen 9 9900X. The two
MiniLang binaries were compiled with 1.3.30. The comparator builds the
[CrypTool 2 group arithmetic](https://github.com/CrypToolProject/CrypTool-2/blob/main/CrypPlugins/EllipticCurveCryptography/EllipticCurve.cs)
at `bbcc87bb` with .NET 10 in Release mode. The same 223-bit scalar multiplies
the published generator on each implementation. Each time includes affine
output. Values are the median milliseconds per operation from three runs of
40 operations after warm-up. Both output coordinates agreed in every run.

| Curve | CrypTool 2 | MiniLangCompilerPy | MiniLangCompilerML |
| --- | ---: | ---: | ---: |
| secp256k1 | 9.670 | 1.130 | 1.105 |
| secp256r1 | 9.402 | 1.185 | 1.187 |
| secp521r1 | 23.790 | 2.960 | 2.953 |
| Curve25519 | 9.529 | 1.273 | 1.270 |
| Ed25519 | 19.153 | 1.612 | 1.620 |

The benchmark scalar is
`8275010459161273218802051641626671116172076035483901450597468136928`.
