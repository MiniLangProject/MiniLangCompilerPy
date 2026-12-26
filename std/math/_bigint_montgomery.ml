// Copyright 2026 Nils Kopal. SPDX-License-Identifier: Apache-2.0
//! Internal x64 Montgomery multiplication on packed 30-bit limbs.

package std.math._bigint_montgomery

/// @internal
function product(output, left, right, modulus, inverse, squaring = 0)
  width = len(modulus)
  if width < 4 or (width & 3) != 0 or len(output) != width + 4 or len(left) < width or len(right) < width then
    return error(1751, "Invalid Montgomery buffer sizes")
  end if
  // The output is separate scratch space with one extra limb. Derive the
  // reduction factor from the low limb, then accumulate both products in one
  // pass and store one limb lower to divide by 2^30. Even with doubled
  // cross-terms when squaring, the accumulator fits in a raw x64 register.
#if TARGET_ARCH == "x64"
  asm unsafe x64(inout output as bytes, in left as bytes, in right as bytes, in modulus as bytes, in inverse as int, in width as int, in squaring as int, scratch at as int, scratch word as int, scratch row as int, scratch digit as int, scratch factor as int, scratch carry as int, scratch cell as int, scratch upper as int, scratch previous as int, scratch reductionLimit as int)
    mov at, 0
    mov word, 0
    label clear
    mov dword [output.data + at], word
    add at, 4
    cmp at, width
    jle clear

    mov row, 0
    label next_row
    mov digit, dword [right.data + row]
    mov at, 0
    mov word, dword [output.data + at]
    cmp squaring, 0
    je first_product
    cmp row, 0
    jne reduction_factor
    label first_product
    mov cell, dword [left.data + at]
    imul cell, digit
    add word, cell
    label reduction_factor
    mov factor, word
    imul factor, inverse
    and factor, 0x3fffffff
    mov cell, dword [modulus.data + at]
    imul cell, factor
    mov carry, word
    add carry, cell
    shr carry, 30
    mov previous, 0
    mov at, 4
    cmp digit, 0
    je zero_row
    cmp squaring, 0
    je start_accumulating

    // In a square, row i contains x[i]^2 at column i and twice the
    // cross-products above it. Below the diagonal only reduction is needed.
    cmp row, 0
    je double_digit
    mov reductionLimit, row
    jmp start_reducing
    // Multiplication by one (conversion out of Montgomery form) has all
    // but its first row here. Reuse the reduction-only part of the square.
    label zero_row
    mov reductionLimit, width
    label start_reducing
    cmp at, reductionLimit
    jge after_reducing
    label reduce_only
    mov word, dword [modulus.data + at]
    imul word, factor
    mov cell, dword [output.data + at]
    add word, cell
    add word, carry
    mov carry, word
    shr carry, 30
    and word, 0x3fffffff
    mov dword [output.data + previous], word
    mov previous, at
    add at, 4
    cmp at, reductionLimit
    jl reduce_only
    label after_reducing
    cmp at, width
    jge carry_out
    mov word, digit
    imul word, digit
    mov cell, dword [modulus.data + at]
    imul cell, factor
    add word, cell
    mov cell, dword [output.data + at]
    add word, cell
    add word, carry
    mov carry, word
    shr carry, 30
    and word, 0x3fffffff
    mov dword [output.data + previous], word
    mov previous, at
    add at, 4
    label double_digit
    shl digit, 1

    label start_accumulating
    cmp at, width
    jge carry_out
    label accumulate
    mov word, dword [left.data + at]
    imul word, digit
    mov cell, dword [modulus.data + at]
    imul cell, factor
    add word, cell
    mov cell, dword [output.data + at]
    add word, cell
    add word, carry
    mov carry, word
    shr carry, 30
    and word, 0x3fffffff
    mov dword [output.data + previous], word
    mov previous, at
    add at, 4
    cmp at, width
    jl accumulate
    label carry_out
    mov upper, dword [output.data + width]
    add upper, carry
    mov word, upper
    and word, 0x3fffffff
    mov dword [output.data + previous], word
    shr upper, 30
    mov dword [output.data + width], upper
    add row, 4
    cmp row, width
    jl next_row

    // At most one subtraction is needed after the last row.
    cmp upper, 0
    jne subtract
    mov at, width
    label compare
    sub at, 4
    mov word, dword [output.data + at]
    mov cell, dword [modulus.data + at]
    cmp word, cell
    jg subtract
    cmp word, cell
    jl done
    cmp at, 0
    jg compare
    label subtract
    mov at, 0
    mov carry, 0
    label subtract_limb
    mov word, dword [output.data + at]
    mov cell, dword [modulus.data + at]
    sub word, cell
    sub word, carry
    mov carry, word
    shr carry, 63
    and word, 0x3fffffff
    mov dword [output.data + at], word
    add at, 4
    cmp at, width
    jl subtract_limb
    mov word, 0
    mov dword [output.data + width], word
    label done
  end asm
#else
  return error(1751, "Packed Montgomery multiplication requires x64")
#endif
end function

/// @internal
function square(output, value, modulus, inverse)
  product(output, value, value, modulus, inverse, 1)
end function
