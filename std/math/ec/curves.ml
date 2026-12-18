// Copyright 2026 Nils Kopal. SPDX-License-Identifier: Apache-2.0
//! Named elliptic-curve parameter sets with verified field and point construction.

package std.math.ec.curves

import std.bytes as bin
import std.math.bigint as big
import std.math.ec as ec
import std.math.ec.field as fields
import std.math.ec._parameters as parameters
import std.string as strs

/// A named curve with its generator, generator order and cofactor.
struct Domain
  name
  curve
  generator
  order
  cofactor
end struct

/// Parse an unsigned hexadecimal integer, optionally prefixed with 0x.
/// @param text Hexadecimal digits, with or without a leading 0x.
function fromHexInteger(text)
  if strs.startsWith(strs.toLowerAscii(text), "0x") then text = strs.substr(text, 2, len(text) - 2) end if
  if len(text) == 0 then return error(1753, "Expected a hexadecimal curve parameter") end if
  if len(text) % 2 != 0 then text = "0" + text end if
  encoded = bin.fromHexOrError(text)
  littleEndian = bytes(len(encoded), 0)
  for i = 0 to len(encoded) - 1
    littleEndian[i] = encoded[len(encoded) - 1 - i]
  end for
  return big.fromUnsignedBytesLE(littleEndian)
end function

/// Return the canonical parameter-set names, including historic teaching curves.
function names()
  rows = parameters.rows()
  result = array(len(rows), "")
  for i = 0 to len(rows) - 1
    result[i] = rows[i][0]
  end for
  return result
end function

/// Map aliases such as P-256 or X25519 onto the canonical set name.
/// @internal
function _canonical(name)
  name = strs.toLowerAscii(name)
  if name == "p-192" or name == "prime192v1" then return "secp192r1" end if
  if name == "p-224" then return "secp224r1" end if
  if name == "p-256" or name == "prime256v1" then return "secp256r1" end if
  if name == "p-384" then return "secp384r1" end if
  if name == "p-521" then return "secp521r1" end if
  if name == "sm2" then return "sm2p256v1" end if
  if name == "x25519" then return "curve25519" end if
  if name == "x448" then return "curve448" end if
  return name
end function

/// Decode one parameter row into a curve, generator, and order.
/// @internal
function _domain(row)
  model = row[1]
  modulus = fromHexInteger(row[2])
  a = fromHexInteger(row[3])
  b = fromHexInteger(row[4])
  curve = void
  if model == "binary" then
    field = fields.binaryField(modulus)
    curve = ec.weierstrass(field, 1, a, 0, 0, b)
  else
    field = fields.prime(modulus)
    if model == "montgomery" then
      curve = ec.montgomery(field, a, b)
    else
      if model == "edwards" then
        curve = ec.twistedEdwards(field, a, b)
      else
        curve = ec.shortWeierstrass(field, a, b)
      end if
    end if
  end if
  generator = ec.point(curve, fromHexInteger(row[5]), fromHexInteger(row[6]))
  return Domain(row[0], curve, generator, fromHexInteger(row[7]), row[8])
end function

/// Look up a named curve. Model aliases such as X25519 return curve parameters,
/// with scalar and point encoding left to the calling protocol.
/// @param name Curve name or alias, matched case-insensitively.
function get(name)
  key = _canonical(name)
  rows = parameters.rows()
  for i = 0 to len(rows) - 1
    if strs.toLowerAscii(rows[i][0]) == key then return _domain(rows[i]) end if
  end for
  return error(1753, "Unknown elliptic-curve parameter set: " + name)
end function
