// Copyright 2026 Nils Kopal. SPDX-License-Identifier: Apache-2.0
//! Elliptic-curve group arithmetic over finite fields.

package std.math.ec

import std.math.bigint as big
import std.math.ec.field as ff

const EC_ERROR = 1753
const CANCELLED_ERROR = 1650
const WEIERSTRASS = 0
const MONTGOMERY = 1
const EDWARDS = 2

/// A nonsingular curve. Coefficients a1 through a6 describe its internal Weierstrass model.
struct Curve
  field
  model
  a1
  a2
  a3
  a4
  a6
  shortForm
  minusThree
  montB
  montBInverse
  offset
  edA
  edD
end struct

/// A read-only point in Jacobian coordinates, with affine x = X/Z² and y = Y/Z³.
struct Point
  curve
  x
  y
  z
end struct

/// @internal
/// Compute the curve discriminant from the general Weierstrass coefficients.
function _discriminant(f, a1, a2, a3, a4, a6)
  a1Squared = ff.square(f, a1)
  a3Squared = ff.square(f, a3)
  a1a3 = ff.multiply(f, a1, a3)
  fourA2 = ff.multiply(f, ff.constant(f, 4), a2)
  b2 = ff.add(f, a1Squared, fourA2)
  b4 = ff.add(f, a1a3, ff.add(f, a4, a4))
  b6 = ff.add(f, a3Squared, ff.multiply(f, ff.constant(f, 4), a6))
  b8 = ff.multiply(f, b2, a6)
  b8 = ff.add(f, b8, ff.multiply(f, a2, a3Squared))
  b8 = ff.subtract(f, b8, ff.multiply(f, a1a3, a4))
  b8 = ff.subtract(f, b8, ff.square(f, a4))
  sum = ff.multiply(f, ff.square(f, b2), b8)
  sum = ff.add(f, sum, ff.multiply(f, ff.constant(f, 8), ff.multiply(f, ff.square(f, b4), b4)))
  sum = ff.add(f, sum, ff.multiply(f, ff.constant(f, 27), ff.square(f, b6)))
  positive = ff.multiply(f, ff.constant(f, 9), ff.multiply(f, ff.multiply(f, b2, b4), b6))
  return ff.subtract(f, positive, sum)
end function

/// @internal
/// Validate the discriminant and assemble a Curve from pre-converted coefficients.
function _curve(f, a1, a2, a3, a4, a6, model, montB, offset, edA, edD)
  if _discriminant(f, a1, a2, a3, a4, a6) == f.zero then return error(EC_ERROR, "Singular elliptic curve") end if
  shortForm = a1 == f.zero and a2 == f.zero and a3 == f.zero
  minusThree = a4 == ff.constant(f, -3)
  montBInverse = f.zero
  if model != WEIERSTRASS then montBInverse = ff.inverse(f, montB) end if
  return Curve(f, model, a1, a2, a3, a4, a6, shortForm, minusThree, montB, montBInverse, offset, edA, edD)
end function

/// Create y² + a1*x*y + a3*y = x³ + a2*x² + a4*x + a6.
/// @param field Finite field the coefficients live in.
/// @param a1 Coefficient of the x*y term.
/// @param a2 Coefficient of the x² term.
/// @param a3 Coefficient of the y term.
/// @param a4 Coefficient of the x term.
/// @param a6 Constant term of the equation.
function weierstrass(field, a1, a2, a3, a4, a6)
  return _curve(field, ff.element(field, a1), ff.element(field, a2), ff.element(field, a3),
    ff.element(field, a4), ff.element(field, a6), WEIERSTRASS, field.zero, field.zero, field.zero, field.zero)
end function

/// Create y² = x³ + a*x + b.
/// @param field Field hosting the short-form curve.
/// @param a Coefficient of x in x³ + a*x + b.
/// @param b Constant term of the curve equation.
function shortWeierstrass(field, a, b)
  return _curve(field, field.zero, field.zero, field.zero, ff.element(field, a), ff.element(field, b),
    WEIERSTRASS, field.zero, field.zero, field.zero, field.zero)
end function

/// @internal
/// Convert Montgomery-form parameters into an equivalent Weierstrass Curve.
function _montgomeryCurve(f, a, b, model, edA, edD)
  if ff.constant(f, 2) == f.zero or b == f.zero then return error(EC_ERROR, "Invalid Montgomery curve parameters") end if
  // X = B*x and Y = B^2*y give a monic Weierstrass equation. When 3 is
  // invertible, a translation eliminates X^2 for the short Jacobian path.
  a2 = ff.multiply(f, a, b)
  a4 = ff.square(f, b)
  a6 = f.zero
  offset = f.zero
  three = ff.constant(f, 3)
  if three != f.zero then
    offset = ff.multiply(f, a2, ff.inverse(f, three))
    offsetSquared = ff.square(f, offset)
    a6 = ff.multiply(f, ff.subtract(f, ff.add(f, offsetSquared, offsetSquared), a4), offset)
    a4 = ff.subtract(f, a4, ff.multiply(f, a2, offset))
    a2 = f.zero
  end if
  return _curve(f, f.zero, a2, f.zero, a4, a6, model, b, offset, edA, edD)
end function

/// Create B*y² = x³ + A*x² + x over a field of odd characteristic.
/// @param field Field of odd characteristic hosting the curve.
/// @param a Montgomery coefficient of the x² term.
/// @param b Montgomery coefficient B of y²; one by default.
function montgomery(field, a, b = 1)
  return _montgomeryCurve(field, ff.element(field, a), ff.element(field, b), MONTGOMERY, field.zero, field.zero)
end function

/// Create a*x² + y² = 1 + d*x²*y² over a field of odd characteristic.
/// @param field Field of odd characteristic hosting the curve.
/// @param a Nonzero coefficient of x², different from d.
/// @param d Nonzero coefficient of the x²*y² term.
function twistedEdwards(field, a, d)
  ea = ff.element(field, a)
  ed = ff.element(field, d)
  two = ff.constant(field, 2)
  if two == field.zero or ea == field.zero or ed == field.zero or ea == ed then
    return error(EC_ERROR, "Invalid twisted Edwards curve parameters")
  end if
  inverseDifference = ff.inverse(field, ff.subtract(field, ea, ed))
  sum = ff.add(field, ea, ed)
  aMont = ff.multiply(field, ff.add(field, sum, sum), inverseDifference)
  bMont = ff.multiply(field, ff.add(field, two, two), inverseDifference)
  return _montgomeryCurve(field, aMont, bMont, EDWARDS, ea, ed)
end function

/// Return the neutral point of a curve.
/// @param curve Curve whose group identity is built.
function identity(curve)
  return Point(curve, curve.field.zero, curve.field.one, curve.field.zero)
end function

/// Report whether a point is the neutral point.
/// @param point Point whose Z coordinate is inspected.
function isIdentity(point)
  return point.z == point.curve.field.zero
end function

/// @internal
/// Verify that an affine pair satisfies the Weierstrass equation and lift it to a Point.
function _checkedPoint(curve, x, y)
  f = curve.field
  yy = ff.square(f, y)
  if curve.a1 != f.zero then yy = ff.add(f, yy, ff.multiply(f, curve.a1, ff.multiply(f, x, y))) end if
  if curve.a3 != f.zero then yy = ff.add(f, yy, ff.multiply(f, curve.a3, y)) end if
  rhs = x
  if curve.a2 != f.zero then rhs = ff.add(f, rhs, curve.a2) end if
  rhs = ff.add(f, ff.multiply(f, rhs, x), curve.a4)
  rhs = ff.add(f, ff.multiply(f, rhs, x), curve.a6)
  if yy != rhs then return error(EC_ERROR, "Point is outside the elliptic curve") end if
  return Point(curve, x, y, f.one)
end function

/// Check a point in the internal Weierstrass model, including points outside an Edwards affine chart.
/// @param curve Curve in its internal Weierstrass model.
/// @param x Affine x coordinate to validate.
/// @param y Affine y coordinate to validate.
function weierstrassPoint(curve, x, y)
  return _checkedPoint(curve, ff.element(curve.field, x), ff.element(curve.field, y))
end function

/// @internal
/// Map Montgomery coordinates into the Weierstrass model and validate the image.
function _mapMontgomery(curve, x, y)
  f = curve.field
  wx = ff.add(f, ff.multiply(f, curve.montB, x), curve.offset)
  wy = ff.multiply(f, ff.square(f, curve.montB), y)
  return _checkedPoint(curve, wx, wy)
end function

/// Check and create an affine point in the curve's declared model.
/// @param curve Curve whose model defines the coordinate system.
/// @param x Coordinate in the curve's declared model.
/// @param y Coordinate in the curve's declared model.
function point(curve, x, y)
  f = curve.field
  px = ff.element(f, x)
  py = ff.element(f, y)
  if curve.model == WEIERSTRASS then return _checkedPoint(curve, px, py) end if
  if curve.model == MONTGOMERY then return _mapMontgomery(curve, px, py) end if

  // Edwards to Montgomery. Handle the identity and the order-two point
  // explicitly before using the rational map.
  if px == f.zero then
    if py == f.one then return identity(curve) end if
    if py == ff.subtract(f, f.zero, f.one) then return _mapMontgomery(curve, f.zero, f.zero) end if
    return error(EC_ERROR, "Point is outside the Edwards curve")
  end if
  numerator = ff.add(f, f.one, py)
  denominator = ff.subtract(f, f.one, py)
  if numerator == f.zero or denominator == f.zero then return error(EC_ERROR, "Point is outside the Edwards curve") end if
  u = ff.multiply(f, numerator, ff.inverse(f, denominator))
  v = ff.multiply(f, u, ff.inverse(f, px))
  return _mapMontgomery(curve, u, v)
end function

/// @internal
/// Convert a Jacobian point to affine form with a precomputed inverse of Z.
function _normalize(point, inverseZ)
  f = point.curve.field
  inverseSquared = ff.square(f, inverseZ)
  x = ff.multiply(f, point.x, inverseSquared)
  y = ff.multiply(f, ff.multiply(f, point.y, inverseSquared), inverseZ)
  return Point(point.curve, x, y, f.one)
end function

/// @internal
/// Return the affine representative, computing the inverse of Z only when needed.
function _affine(point)
  f = point.curve.field
  if point.z == f.one or point.z == f.zero then return point end if
  return _normalize(point, ff.inverse(f, point.z))
end function

/// Return [x,y] in the internal Weierstrass model, or void for its point at infinity.
/// @param point Point to normalize and read out.
function weierstrassCoordinates(point)
  if isIdentity(point) then return void end if
  normalized = _affine(point)
  f = normalized.curve.field
  return [ff.coordinates(f, normalized.x), ff.coordinates(f, normalized.y)]
end function

/// Return [x,y] in the curve's declared model. An Edwards point outside the affine chart
/// can be read with weierstrassCoordinates. Other models return void at infinity.
/// @param point Point to convert into its declared model.
function coordinates(point)
  curve = point.curve
  f = curve.field
  if curve.model == WEIERSTRASS then return weierstrassCoordinates(point) end if
  if isIdentity(point) then
    if curve.model == MONTGOMERY then return void end if
    return [ff.coordinates(f, f.zero), ff.coordinates(f, f.one)]
  end if
  normalized = _affine(point)
  u = ff.multiply(f, ff.subtract(f, normalized.x, curve.offset), curve.montBInverse)
  v = ff.multiply(f, normalized.y, ff.square(f, curve.montBInverse))
  if curve.model == MONTGOMERY then return [ff.coordinates(f, u), ff.coordinates(f, v)] end if
  if u == f.zero and v == f.zero then return [ff.coordinates(f, f.zero), ff.coordinates(f, ff.subtract(f, f.zero, f.one))] end if
  denominator = ff.add(f, u, f.one)
  if denominator == f.zero or v == f.zero then return error(EC_ERROR, "Point is outside the affine Edwards chart") end if
  x = ff.multiply(f, u, ff.inverse(f, v))
  y = ff.multiply(f, ff.subtract(f, u, f.one), ff.inverse(f, denominator))
  return [ff.coordinates(f, x), ff.coordinates(f, y)]
end function

/// @internal
/// Fold the a1 and a3 terms of the curve equation into a y coordinate.
function _adjustY(curve, y, x, z)
  f = curve.field
  if curve.a1 != f.zero then y = ff.subtract(f, y, ff.multiply(f, curve.a1, ff.multiply(f, x, z))) end if
  if curve.a3 != f.zero then y = ff.subtract(f, y, ff.multiply(f, curve.a3, ff.multiply(f, z, ff.square(f, z)))) end if
  return y
end function

/// Negate a point in its group.
/// @param point Point to negate.
function negate(point)
  if isIdentity(point) then return point end if
  curve = point.curve
  y = _adjustY(curve, ff.subtract(curve.field, curve.field.zero, point.y), point.x, point.z)
  return Point(curve, point.x, y, point.z)
end function

/// @internal
/// Fold the a1 and a2 terms of the curve equation into an x coordinate.
function _adjustX(curve, x, numerator, z)
  f = curve.field
  if curve.a1 != f.zero then x = ff.add(f, x, ff.multiply(f, curve.a1, ff.multiply(f, numerator, z))) end if
  if curve.a2 != f.zero then x = ff.subtract(f, x, ff.multiply(f, curve.a2, ff.square(f, z))) end if
  return x
end function

/// @internal
/// Doubling formulas for short Weierstrass curves, with the a4 = -3 shortcut.
function _shortDouble(point)
  curve = point.curve
  f = curve.field
  if point.y == f.zero then return identity(curve) end if
  yy = ff.square(f, point.y)
  s = ff.multiply(f, point.x, yy)
  s = ff.add(f, s, s)
  s = ff.add(f, s, s)
  m = f.zero
  if curve.minusThree then
    zz = ff.square(f, point.z)
    m = ff.multiply(f, ff.subtract(f, point.x, zz), ff.add(f, point.x, zz))
    m = ff.add(f, m, ff.add(f, m, m))
  else
    xx = ff.square(f, point.x)
    m = ff.add(f, xx, ff.add(f, xx, xx))
    if curve.a4 != f.zero then
      m = ff.add(f, m, ff.multiply(f, curve.a4, ff.square(f, ff.square(f, point.z))))
    end if
  end if
  x = ff.subtract(f, ff.square(f, m), ff.add(f, s, s))
  t = ff.square(f, yy)
  t = ff.add(f, t, t)
  t = ff.add(f, t, t)
  t = ff.add(f, t, t)
  y = ff.subtract(f, ff.multiply(f, m, ff.subtract(f, s, x)), t)
  z = ff.multiply(f, ff.add(f, point.y, point.y), point.z)
  return Point(curve, x, y, z)
end function

/// Double a point using projective formulas that also cover characteristics 2 and 3.
/// @param point Point to double.
function double(point)
  if isIdentity(point) then return point end if
  curve = point.curve
  if curve.shortForm then return _shortDouble(point) end if
  f = curve.field
  zz = ff.square(f, point.z)
  d = ff.add(f, point.y, point.y)
  if curve.a1 != f.zero then d = ff.add(f, d, ff.multiply(f, curve.a1, ff.multiply(f, point.x, point.z))) end if
  if curve.a3 != f.zero then d = ff.add(f, d, ff.multiply(f, curve.a3, ff.multiply(f, zz, point.z))) end if
  if d == f.zero then return identity(curve) end if
  xx = ff.square(f, point.x)
  n = ff.add(f, xx, ff.add(f, xx, xx))
  if curve.a2 != f.zero then
    t = ff.multiply(f, curve.a2, ff.multiply(f, point.x, zz))
    n = ff.add(f, n, ff.add(f, t, t))
  end if
  if curve.a4 != f.zero then n = ff.add(f, n, ff.multiply(f, curve.a4, ff.square(f, zz))) end if
  if curve.a1 != f.zero then n = ff.subtract(f, n, ff.multiply(f, curve.a1, ff.multiply(f, point.y, point.z))) end if
  z = ff.multiply(f, d, point.z)
  d2 = ff.square(f, d)
  xd = ff.multiply(f, point.x, d2)
  x = _adjustX(curve, ff.subtract(f, ff.square(f, n), ff.add(f, xd, xd)), n, z)
  y = ff.subtract(f, ff.multiply(f, n, ff.subtract(f, xd, x)), ff.multiply(f, point.y, ff.multiply(f, d, d2)))
  return Point(curve, x, _adjustY(curve, y, x, z), z)
end function

// Transport the two points to common powers of Z. Affine table entries
// avoid their Z products in the mixed Jacobian addition path.
/// @internal
/// Rescale two Jacobian points to common powers of Z for mixed addition.
function _aligned(left, right)
  f = left.curve.field
  a = left.x
  b = right.x
  c = left.y
  d = right.y
  if right.z != f.one then
    zz = ff.square(f, right.z)
    a = ff.multiply(f, a, zz)
    c = ff.multiply(f, c, ff.multiply(f, zz, right.z))
  end if
  if left.z != f.one then
    zz = ff.square(f, left.z)
    b = ff.multiply(f, b, zz)
    d = ff.multiply(f, d, ff.multiply(f, zz, left.z))
  end if
  return [a, b, c, d]
end function

/// @internal
/// Generic Jacobian addition of two non-identity points on one curve.
function _add(left, right)
  if isIdentity(left) then return right end if
  if isIdentity(right) then return left end if
  curve = left.curve
  f = curve.field
  aligned = _aligned(left, right)
  h = ff.subtract(f, aligned[1], aligned[0])
  n = ff.subtract(f, aligned[3], aligned[2])
  if h == f.zero then
    if n == f.zero then return double(left) end if
    return identity(curve)
  end if
  z = ff.multiply(f, h, left.z)
  if right.z != f.one then z = ff.multiply(f, z, right.z) end if
  h2 = ff.square(f, h)
  h3 = ff.multiply(f, h, h2)
  u = ff.multiply(f, aligned[0], h2)
  x = ff.subtract(f, ff.subtract(f, ff.square(f, n), h3), ff.add(f, u, u))
  x = _adjustX(curve, x, n, z)
  y = ff.subtract(f, ff.multiply(f, n, ff.subtract(f, u, x)), ff.multiply(f, aligned[2], h3))
  return Point(curve, x, _adjustY(curve, y, x, z), z)
end function

/// @internal
/// Check whether two curves share field and all model coefficients.
function _sameCurve(left, right)
  if left == right then return true end if
  if left.model != right.model or not ff._same(left.field, right.field) then return false end if
  return (left.a1 == right.a1 and left.a2 == right.a2 and left.a3 == right.a3 and left.a4 == right.a4 and
    left.a6 == right.a6 and left.montB == right.montB and left.offset == right.offset and
    left.edA == right.edA and left.edD == right.edD)
end function

/// Add points on the same curve.
/// @param left First summand.
/// @param right Second summand on the same curve.
function add(left, right)
  if not _sameCurve(left.curve, right.curve) then return error(EC_ERROR, "Points must be on the same curve") end if
  return _add(left, right)
end function

/// Subtract points on the same curve.
/// @param left Minuend point.
/// @param right Point to subtract.
function subtract(left, right)
  return add(left, negate(right))
end function

/// Compare two points without converting them to affine coordinates.
/// @param left Point to compare.
/// @param right Other point on the same curve.
function equal(left, right)
  if not _sameCurve(left.curve, right.curve) then return false end if
  if isIdentity(left) or isIdentity(right) then return isIdentity(left) and isIdentity(right) end if
  aligned = _aligned(left, right)
  return aligned[0] == aligned[1] and aligned[2] == aligned[3]
end function

/// @internal
/// Raise CANCELLED_ERROR when the optional predicate reports cancellation.
function _checkCancellation(cancelled, state)
  if cancelled != void and cancelled(state) then return error(CANCELLED_ERROR, "Elliptic-curve multiplication cancelled") end if
end function

/// @internal
/// Normalize a window table to affine form with one batched field inversion.
function _normalizeTable(table)
  f = table[0].curve.field
  prefixes = array(len(table), f.one)
  product = f.one
  for i = 0 to len(table) - 1
    prefixes[i] = product
    z = table[i].z
    if z != f.one and z != f.zero then product = ff.multiply(f, product, z) end if
  end for
  inverse = ff.inverse(f, product)
  for i = len(table) - 1 to 0
    z = table[i].z
    if z == f.one or z == f.zero then continue end if
    table[i] = _normalize(table[i], ff.multiply(f, inverse, prefixes[i]))
    inverse = ff.multiply(f, inverse, z)
  end for
end function

/// Multiply a point by a signed scalar, optionally polling cancelled(state).
/// The generic group operations use data-dependent timing.
/// @param point Base point to scale.
/// @param scalar Signed multiplier, given as int or bigint.
/// @param cancelled Optional predicate polled between window steps.
/// @param state Opaque value passed to the cancelled predicate.
function multiply(point, scalar, cancelled = void, state = void)
  if typeof(scalar) == "int" then scalar = big.fromInt(scalar) end if
  _checkCancellation(cancelled, state)
  count = big.bitLength(scalar)
  if count == 0 or isIdentity(point) then return identity(point.curve) end if
  if scalar.negative then point = negate(point) end if
  window = big._windowSize(scalar.limbs, count)
  if window > 4 then window = 4 end if
  table = array(1 << (window - 1), point)
  if window > 1 then
    twice = double(point)
    for i = 1 to len(table) - 1
      _checkCancellation(cancelled, state)
      table[i] = _add(table[i - 1], twice)
    end for
    _normalizeTable(table)
  end if
  result = void
  top = count - 1
  while top >= 0
    _checkCancellation(cancelled, state)
    low = top
    digit = big._bit(scalar.limbs, top)
    if digit != 0 then
      low = top - window + 1
      if low < 0 then low = 0 end if
      while big._bit(scalar.limbs, low) == 0
        low = low + 1
      end while
      i = top - 1
      while i >= low
        digit = (digit << 1) | big._bit(scalar.limbs, i)
        i = i - 1
      end while
    end if
    if result == void then
      result = table[digit >> 1]
    else
      for i = low to top
        result = double(result)
      end for
      if digit != 0 then result = _add(result, table[digit >> 1]) end if
    end if
    top = low - 1
  end while
  return result
end function
