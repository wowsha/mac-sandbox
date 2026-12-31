/* This file is part of the dynarmic project.
 * Copyright (c) 2018 MerryMage
 * SPDX-License-Identifier: 0BSD
 */

#include "dynarmic/frontend/A64/translate/impl/impl.h"

namespace Dynarmic::A64 {
namespace {
bool FPCompare(TranslatorVisitor& v, Imm<2> type, Vec Vm, Vec Vn, bool exc_on_qnan, bool cmp_with_zero) {
    const auto datasize = FPGetDataSize(type);
    if (!datasize) {
        return v.UnallocatedEncoding();
    }

    if (*datasize == 16) {
        // AArch64 scalar FCMP/FCMPE support half-precision operands. Convert
        // both halves to single precision (exact) so the existing 32-bit
        // compare path handles NaN/zero/sign and NZCV semantics.
        const IR::U16 operand1_h = v.V_scalar(16, Vn);
        const IR::U16 operand2_h =
            cmp_with_zero ? v.ir.Imm16(0) : IR::U16(v.V_scalar(16, Vm));
        const IR::U32 operand1 = v.ir.FPHalfToSingle(operand1_h, FP::RoundingMode::ToNearest_TieEven);
        const IR::U32 operand2 = v.ir.FPHalfToSingle(operand2_h, FP::RoundingMode::ToNearest_TieEven);
        const auto nzcv = v.ir.FPCompare(operand1, operand2, exc_on_qnan);
        v.ir.SetNZCV(nzcv);
        return true;
    }

    const IR::U32U64 operand1 = v.V_scalar(*datasize, Vn);
    IR::U32U64 operand2;
    if (cmp_with_zero) {
        operand2 = v.I(*datasize, 0);
    } else {
        operand2 = v.V_scalar(*datasize, Vm);
    }

    const auto nzcv = v.ir.FPCompare(operand1, operand2, exc_on_qnan);
    v.ir.SetNZCV(nzcv);
    return true;
}
}  // Anonymous namespace

bool TranslatorVisitor::FCMP_float(Imm<2> type, Vec Vm, Vec Vn, bool cmp_with_zero) {
    return FPCompare(*this, type, Vm, Vn, false, cmp_with_zero);
}

bool TranslatorVisitor::FCMPE_float(Imm<2> type, Vec Vm, Vec Vn, bool cmp_with_zero) {
    return FPCompare(*this, type, Vm, Vn, true, cmp_with_zero);
}

}  // namespace Dynarmic::A64
