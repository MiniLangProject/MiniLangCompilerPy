// Copyright 2026 Nils Kopal. SPDX-License-Identifier: Apache-2.0
//! Modular addition and subtraction on packed Montgomery residues.

package std.math.ec._prime

/// Add two packed 30-bit-limb residues modulo the packed prime.
/// @internal
function sum(left, right, modulus)
  width = len(modulus)
  if width < 4 or (width & 3) != 0 or len(left) < width or len(right) < width then
    return error(1752, "Invalid packed prime-field value")
  end if
  output = bytes(width + 4, 0)
  asm unsafe x64(inout output as bytes, in left as bytes, in right as bytes, in modulus as bytes, in width as int, scratch at as int, scratch word as int, scratch other as int, scratch carry as int)
    mov at, 0
    mov carry, 0
    label add_limb
    mov word, dword [left.data + at]
    mov other, dword [right.data + at]
    add word, other
    add word, carry
    mov carry, word
    shr carry, 30
    and word, 0x3fffffff
    mov dword [output.data + at], word
    add at, 4
    cmp at, width
    jl add_limb
    cmp carry, 0
    jne subtract
    label compare
    sub at, 4
    mov word, dword [output.data + at]
    mov other, dword [modulus.data + at]
    cmp word, other
    jg subtract
    cmp word, other
    jl done
    cmp at, 0
    jg compare
    label subtract
    mov at, 0
    mov carry, 0
    label subtract_limb
    mov word, dword [output.data + at]
    mov other, dword [modulus.data + at]
    sub word, other
    sub word, carry
    mov carry, word
    shr carry, 63
    and word, 0x3fffffff
    mov dword [output.data + at], word
    add at, 4
    cmp at, width
    jl subtract_limb
    label done
  end asm
  return output
end function

/// Subtract packed residues modulo the prime, folding borrows back in.
/// @internal
function difference(left, right, modulus)
  width = len(modulus)
  if width < 4 or (width & 3) != 0 or len(left) < width or len(right) < width then
    return error(1752, "Invalid packed prime-field value")
  end if
  output = bytes(width + 4, 0)
  asm unsafe x64(inout output as bytes, in left as bytes, in right as bytes, in modulus as bytes, in width as int, scratch at as int, scratch word as int, scratch other as int, scratch carry as int)
    mov at, 0
    mov carry, 0
    label subtract_limb
    mov word, dword [left.data + at]
    mov other, dword [right.data + at]
    sub word, other
    sub word, carry
    mov carry, word
    shr carry, 63
    and word, 0x3fffffff
    mov dword [output.data + at], word
    add at, 4
    cmp at, width
    jl subtract_limb
    cmp carry, 0
    je done
    mov at, 0
    mov carry, 0
    label add_limb
    mov word, dword [output.data + at]
    mov other, dword [modulus.data + at]
    add word, other
    add word, carry
    mov carry, word
    shr carry, 30
    and word, 0x3fffffff
    mov dword [output.data + at], word
    add at, 4
    cmp at, width
    jl add_limb
    label done
  end asm
  return output
end function
