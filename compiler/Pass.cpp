// This file is part of SymCC.
//
// SymCC is free software: you can redistribute it and/or modify it under the
// terms of the GNU General Public License as published by the Free Software
// Foundation, either version 3 of the License, or (at your option) any later
// version.
//
// SymCC is distributed in the hope that it will be useful, but WITHOUT ANY
// WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
// A PARTICULAR PURPOSE. See the GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License along with
// SymCC. If not, see <https://www.gnu.org/licenses/>.

#include "Pass.h"

#include <cstdlib>
#include <fcntl.h>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>

#include <llvm/ADT/SmallPtrSet.h>
#include <llvm/ADT/SmallVector.h>
#include <llvm/Analysis/ValueTracking.h>
#include <llvm/CodeGen/IntrinsicLowering.h>
#include <llvm/CodeGen/TargetLowering.h>
#include <llvm/CodeGen/TargetSubtargetInfo.h>
#include <llvm/IR/Constants.h>
#include <llvm/IR/GlobalVariable.h>
#include <llvm/IR/IRBuilder.h>
#include <llvm/IR/InstIterator.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/IntrinsicInst.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/Verifier.h>
#include <llvm/Target/TargetMachine.h>
#include <llvm/Target/TargetOptions.h>
#include <llvm/Transforms/Utils/ModuleUtils.h>

#if LLVM_VERSION_MAJOR < 14
#include <llvm/Support/TargetRegistry.h>
#else
#include <llvm/MC/TargetRegistry.h>
#endif

#include "Runtime.h"
#include "Symbolizer.h"

using namespace llvm;

#ifndef NDEBUG
#define DEBUG(X)                                                               \
  do {                                                                         \
    X;                                                                         \
  } while (false)
#else
#define DEBUG(X) ((void)0)
#endif

char SymbolizeLegacyPass::ID = 0;

namespace {

static constexpr char kSymCtorName[] = "__sym_ctor";

struct AutoConcretizeConfig {
  bool enabled = false;
  std::string reportPath;
  std::vector<std::string> forceConcretizePatterns;
  std::vector<std::string> forceSymbolizePatterns;
};

bool parseEnvBool(const char *raw) {
  if (raw == nullptr || *raw == '\0')
    return false;
  StringRef s(raw);
  return s == "1" || s.equals_insensitive("true") ||
         s.equals_insensitive("yes") || s.equals_insensitive("on");
}

std::vector<std::string> splitCsvPatterns(const char *raw) {
  std::vector<std::string> out;
  if (raw == nullptr || *raw == '\0')
    return out;
  StringRef rest(raw);
  while (!rest.empty()) {
    auto [head, tail] = rest.split(',');
    head = head.trim();
    if (!head.empty())
      out.push_back(head.str());
    rest = tail;
  }
  return out;
}

const AutoConcretizeConfig &getAutoConcretizeConfig() {
  static AutoConcretizeConfig cfg = []() {
    AutoConcretizeConfig c;
    c.enabled = parseEnvBool(std::getenv("SYMCC_AUTO_CONCRETIZE_NONLINEAR"));
    if (const char *rep = std::getenv("SYMCC_AUTO_CONCRETIZE_REPORT");
        rep != nullptr && *rep != '\0') {
      c.reportPath = rep;
    }
    c.forceConcretizePatterns =
        splitCsvPatterns(std::getenv("SYMCC_CONCRETIZE_FUNCTIONS"));
    c.forceSymbolizePatterns =
        splitCsvPatterns(std::getenv("SYMCC_FORCE_SYMBOLIZE_FUNCTIONS"));
    return c;
  }();
  return cfg;
}

bool wildcardMatch(StringRef text, StringRef pattern) {
  size_t ti = 0;
  size_t pi = 0;
  size_t starIdx = StringRef::npos;
  size_t matchIdx = 0;
  while (ti < text.size()) {
    if (pi < pattern.size() && (pattern[pi] == '?' || pattern[pi] == text[ti])) {
      ++ti;
      ++pi;
    } else if (pi < pattern.size() && pattern[pi] == '*') {
      starIdx = pi++;
      matchIdx = ti;
    } else if (starIdx != StringRef::npos) {
      pi = starIdx + 1;
      ti = ++matchIdx;
    } else {
      return false;
    }
  }
  while (pi < pattern.size() && pattern[pi] == '*')
    ++pi;
  return pi == pattern.size();
}

bool matchesAnyPattern(StringRef name, const std::vector<std::string> &pats) {
  for (const auto &pat : pats) {
    if (wildcardMatch(name, pat))
      return true;
  }
  return false;
}

bool isAllowedPureHelperCall(const Function *callee) {
  if (callee == nullptr)
    return false;
  if (callee->isIntrinsic())
    return true;
  StringRef name = callee->getName();
  return name == "__stack_chk_fail" || name == "__assert_fail" ||
         name == "memcpy" || name == "memmove" || name == "memset" ||
         name == "bzero" || name == "__memcpy_chk" ||
         name == "__memmove_chk" || name == "__memset_chk";
}

bool isConstGlobalTableLoad(const LoadInst *LI) {
  const Value *base = getUnderlyingObject(LI->getPointerOperand());
  if (const auto *GV = dyn_cast_or_null<GlobalVariable>(base)) {
    return GV->isConstant();
  }
  return false;
}

bool isHashMultiplier(const Instruction *I) {
  if (I->getOpcode() != Instruction::Mul)
    return false;
  auto *intTy = dyn_cast<IntegerType>(I->getType());
  if (!intTy || intTy->getBitWidth() < 16)
    return false;
  const auto *c0 = dyn_cast<ConstantInt>(I->getOperand(0));
  const auto *c1 = dyn_cast<ConstantInt>(I->getOperand(1));
  if (!c0 && !c1)
    return true;
  const ConstantInt *ci = c0 ? c0 : c1;
  if (ci->getBitWidth() > 64)
    return true;
  const uint64_t val = ci->getZExtValue();
  return val > 255ULL && (val & (val - 1ULL)) != 0ULL;
}

bool isRotateInstruction(const Instruction *I) {
  if (const auto *II = dyn_cast<IntrinsicInst>(I)) {
    return II->getIntrinsicID() == Intrinsic::fshl ||
           II->getIntrinsicID() == Intrinsic::fshr;
  }
  if (I->getOpcode() != Instruction::Or && I->getOpcode() != Instruction::Xor)
    return false;
  const auto *op0 = dyn_cast<BinaryOperator>(I->getOperand(0));
  const auto *op1 = dyn_cast<BinaryOperator>(I->getOperand(1));
  if (!op0 || !op1)
    return false;
  const bool leftRight =
      (op0->getOpcode() == Instruction::Shl &&
       op1->getOpcode() == Instruction::LShr) ||
      (op0->getOpcode() == Instruction::LShr &&
       op1->getOpcode() == Instruction::Shl);
  return leftRight && op0->getOperand(0) == op1->getOperand(0);
}

bool isLargeNonTrivialConst(const Value *V, unsigned bitWidth) {
  const auto *ci = dyn_cast<ConstantInt>(V);
  if (!ci || ci->getBitWidth() > 64)
    return false;
  const uint64_t val = ci->getZExtValue();
  const uint64_t mask =
      (bitWidth == 64) ? ~0ULL : ((1ULL << bitWidth) - 1ULL);
  return val >= 0x10000ULL && val != mask;
}

bool isBitwiseCrcPolyXor(const Instruction *I) {
  if (I->getOpcode() != Instruction::Xor)
    return false;
  auto *intTy = dyn_cast<IntegerType>(I->getType());
  if (!intTy || intTy->getBitWidth() < 32 || intTy->getBitWidth() > 64)
    return false;
  const unsigned bw = intTy->getBitWidth();
  auto hasPolyConst = [bw](const Value *V) -> bool {
    if (isLargeNonTrivialConst(V, bw))
      return true;
    if (const auto *SI = dyn_cast<SelectInst>(V)) {
      return isLargeNonTrivialConst(SI->getTrueValue(), bw) ||
             isLargeNonTrivialConst(SI->getFalseValue(), bw);
    }
    if (const auto *BO = dyn_cast<BinaryOperator>(V)) {
      if (BO->getOpcode() == Instruction::And) {
        return isLargeNonTrivialConst(BO->getOperand(0), bw) ||
               isLargeNonTrivialConst(BO->getOperand(1), bw);
      }
    }
    return false;
  };
  return hasPolyConst(I->getOperand(0)) != hasPolyConst(I->getOperand(1));
}

struct NonLinearAnalysis {
  bool shouldConcretize = false;
  std::string reason;
  unsigned mixScore = 0;
  unsigned constTableLoads = 0;
  unsigned instCount = 0;
};

NonLinearAnalysis analyzeNonLinearFunction(const Function &F) {
  NonLinearAnalysis result;
  if (F.isDeclaration())
    return result;

  unsigned totalInsts = 0;
  unsigned fnRotates = 0;
  unsigned fnXors = 0;
  unsigned fnShifts = 0;
  unsigned fnAddSub = 0;
  unsigned fnHashMuls = 0;
  unsigned fnConstTableLoads = 0;
  bool hasLargeSwitch = false;
  SmallVector<const PHINode *, 16> candidatePHIs;

  for (const auto &BB : F) {
    if (const auto *SI = dyn_cast<SwitchInst>(BB.getTerminator())) {
      if (SI->getNumCases() >= 12)
        hasLargeSwitch = true;
    }
    for (const auto &I : BB) {
      ++totalInsts;
      if (const auto *CB = dyn_cast<CallBase>(&I)) {
        if (!isAllowedPureHelperCall(CB->getCalledFunction())) {
          // Purity guard: functions invoking protocol helpers, allocators, or
          // indirect callbacks stay symbolized.
          return result;
        }
      }
      if (const auto *PN = dyn_cast<PHINode>(&I)) {
        if (const auto *intTy = dyn_cast<IntegerType>(PN->getType())) {
          if (intTy->getBitWidth() >= 16 && PN->getNumIncomingValues() < 8)
            candidatePHIs.push_back(PN);
        }
      }
      if (const auto *LI = dyn_cast<LoadInst>(&I)) {
        if (isConstGlobalTableLoad(LI))
          ++fnConstTableLoads;
      }
      if (isRotateInstruction(&I)) {
        ++fnRotates;
      }
      if (const auto *intTy = dyn_cast<IntegerType>(I.getType());
          intTy != nullptr && intTy->getBitWidth() >= 16) {
        switch (I.getOpcode()) {
        case Instruction::Xor:
          ++fnXors;
          break;
        case Instruction::Shl:
        case Instruction::LShr:
        case Instruction::AShr:
          ++fnShifts;
          break;
        case Instruction::Add:
        case Instruction::Sub:
          ++fnAddSub;
          break;
        case Instruction::Mul:
          if (isHashMultiplier(&I))
            ++fnHashMuls;
          break;
        default:
          break;
        }
      }
    }
  }

  result.instCount = totalInsts;
  result.constTableLoads = fnConstTableLoads;
  if (totalInsts < 10)
    return result;

  // Analyze loop-carried SSA cycles rooted at integer PHINodes (>= 16 bits).
  for (const PHINode *PN : candidatePHIs) {
    SmallPtrSet<const Instruction *, 32> fwdSet;
    SmallVector<const Instruction *, 64> worklist;
    fwdSet.insert(PN);
    worklist.push_back(PN);

    while (!worklist.empty() && fwdSet.size() < 256) {
      const Instruction *cur = worklist.pop_back_val();
      for (const User *U : cur->users()) {
        const auto *UI = dyn_cast<Instruction>(U);
        if (!UI || UI->getFunction() != &F)
          continue;
        if (isa<StoreInst>(UI) || isa<BranchInst>(UI) || isa<ReturnInst>(UI))
          continue;
        if (isa<CallBase>(UI)) {
          if (!isRotateInstruction(UI))
            continue;
        }
        if (const auto *LI = dyn_cast<LoadInst>(UI)) {
          if (!isConstGlobalTableLoad(LI))
            continue;
        }
        if (fwdSet.insert(UI).second)
          worklist.push_back(UI);
      }
    }

    SmallPtrSet<const Instruction *, 32> cycleSet;
    SmallVector<const Instruction *, 64> backWork;
    for (unsigned i = 0; i < PN->getNumIncomingValues(); ++i) {
      if (const auto *incI = dyn_cast<Instruction>(PN->getIncomingValue(i))) {
        if (fwdSet.count(incI) && cycleSet.insert(incI).second)
          backWork.push_back(incI);
      }
    }
    while (!backWork.empty()) {
      const Instruction *cur = backWork.pop_back_val();
      if (cur == PN)
        continue;
      for (const Use &op : cur->operands()) {
        if (const auto *opI = dyn_cast<Instruction>(op.get())) {
          if (fwdSet.count(opI) && cycleSet.insert(opI).second)
            backWork.push_back(opI);
        }
      }
    }

    if (cycleSet.empty())
      continue;

    unsigned cycXors = 0;
    unsigned cycRotates = 0;
    unsigned cycShifts = 0;
    unsigned cycAddSub = 0;
    unsigned cycHashMuls = 0;
    unsigned cycTableLoads = 0;
    unsigned cycPolyXors = 0;
    bool hasVmSwitchPhi = false;

    for (const Instruction *CI : cycleSet) {
      if (const auto *CP = dyn_cast<PHINode>(CI)) {
        if (CP->getNumIncomingValues() >= 6) {
          hasVmSwitchPhi = true;
          break;
        }
      }
      if (const auto *LI = dyn_cast<LoadInst>(CI)) {
        if (isConstGlobalTableLoad(LI))
          ++cycTableLoads;
      }
      if (isRotateInstruction(CI))
        ++cycRotates;
      if (isBitwiseCrcPolyXor(CI))
        ++cycPolyXors;
      if (const auto *intTy = dyn_cast<IntegerType>(CI->getType());
          intTy != nullptr && intTy->getBitWidth() >= 16) {
        switch (CI->getOpcode()) {
        case Instruction::Xor:
          ++cycXors;
          break;
        case Instruction::Shl:
        case Instruction::LShr:
        case Instruction::AShr:
          ++cycShifts;
          break;
        case Instruction::Add:
        case Instruction::Sub:
          ++cycAddSub;
          break;
        case Instruction::Mul:
          if (isHashMultiplier(CI))
            ++cycHashMuls;
          break;
        default:
          break;
        }
      }
    }
    if (hasVmSwitchPhi)
      continue;

    const unsigned cycScore =
        cycXors * 2 + cycRotates * 3 + cycShifts + cycHashMuls * 3 +
        cycTableLoads * 4 + cycPolyXors * 3;
    if (cycScore > result.mixScore)
      result.mixScore = cycScore;

    if (cycXors >= 2 && (cycRotates >= 1 || cycShifts >= 2) && cycAddSub >= 1) {
      result.shouldConcretize = true;
      result.reason = "cyclic_arx";
      return result;
    }
    if (cycTableLoads >= 1 && cycXors >= 1 &&
        (cycShifts >= 1 || cycRotates >= 1 || cycXors >= 2)) {
      result.shouldConcretize = true;
      result.reason = "cyclic_const_table_xor";
      return result;
    }
    if (cycHashMuls >= 1 &&
        (cycXors >= 1 || cycRotates >= 1 || cycShifts >= 2)) {
      result.shouldConcretize = true;
      result.reason = "cyclic_mul_mix";
      return result;
    }
    if (cycPolyXors >= 1 && cycShifts >= 1) {
      result.shouldConcretize = true;
      result.reason = "cyclic_bitwise_crc";
      return result;
    }
  }

  // Unrolled pure ARX / avalanche functions (e.g., fmix32, unrolled SipHash).
  const unsigned fnScore =
      fnRotates * 3 + fnXors * 2 + fnHashMuls * 3 + fnConstTableLoads * 2;
  if (fnScore > result.mixScore)
    result.mixScore = fnScore;

  if (!hasLargeSwitch) {
    const unsigned denseMix = fnRotates + fnXors + fnHashMuls;
    if ((fnRotates >= 3 && fnXors >= 3 && (fnAddSub >= 2 || fnHashMuls >= 1) &&
         denseMix * 100 >= totalInsts * 12) ||
        (fnXors >= 3 && fnShifts >= 3 && fnHashMuls >= 2)) {
      result.shouldConcretize = true;
      result.reason = "unrolled_arx_avalanche";
      return result;
    }
  }

  return result;
}

void appendAutoConcretizeReport(const Function &F, const std::string &reason,
                                unsigned mixScore, unsigned constTableLoads,
                                unsigned instCount) {
  const auto &cfg = getAutoConcretizeConfig();
  if (cfg.reportPath.empty())
    return;
  std::ostringstream oss;
  oss << F.getParent()->getSourceFileName() << '\t' << F.getName().str() << '\t'
      << reason << '\t' << mixScore << '\t' << constTableLoads << '\t'
      << instCount << '\n';
  const std::string line = oss.str();
  const int fd =
      ::open(cfg.reportPath.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
  if (fd >= 0) {
    const ssize_t ignored = ::write(fd, line.data(), line.size());
    (void)ignored;
    ::close(fd);
  }
}

bool concretizeFunctionOutputs(Function &F) {
  Module &M = *F.getParent();
  const DataLayout &DL = M.getDataLayout();
  IntegerType *intPtrTy = DL.getIntPtrType(M.getContext());
  Runtime runtime(M);
  bool modified = false;

  SmallVector<Instruction *, 16> nonLocalWrites;
  for (auto &I : instructions(F)) {
    if (auto *SI = dyn_cast<StoreInst>(&I)) {
      const Value *base = getUnderlyingObject(SI->getPointerOperand());
      if (const auto *AI = dyn_cast_or_null<AllocaInst>(base);
          AI != nullptr && AI->getFunction() == &F) {
        continue;
      }
      nonLocalWrites.push_back(SI);
    } else if (auto *MI = dyn_cast<MemIntrinsic>(&I)) {
      const Value *base = getUnderlyingObject(MI->getRawDest());
      if (const auto *AI = dyn_cast_or_null<AllocaInst>(base);
          AI != nullptr && AI->getFunction() == &F) {
        continue;
      }
      nonLocalWrites.push_back(MI);
    }
  }

  for (Instruction *W : nonLocalWrites) {
    IRBuilder<> IRB(W);
    auto *nullExpr =
        ConstantPointerNull::get(IRB.getInt8Ty()->getPointerTo());
    if (auto *SI = dyn_cast<StoreInst>(W)) {
      Type *valTy = SI->getValueOperand()->getType();
      const uint64_t storeSize = DL.getTypeStoreSize(valTy);
      if (storeSize > 0) {
        IRB.CreateCall(runtime.writeMemory,
                       {IRB.CreatePtrToInt(SI->getPointerOperand(), intPtrTy),
                        ConstantInt::get(intPtrTy, storeSize), nullExpr,
                        IRB.getInt1(DL.isLittleEndian() ? 1 : 0)});
        modified = true;
      }
    } else if (auto *MI = dyn_cast<MemIntrinsic>(W)) {
      IRB.CreateCall(runtime.memset,
                     {MI->getRawDest(), nullExpr,
                      IRB.CreateZExtOrTrunc(MI->getLength(), intPtrTy)});
      modified = true;
    }
  }

  if (modified) {
    assert(!verifyFunction(F, &errs()) &&
           "Concretized function produced invalid bitcode");
  }
  return modified;
}

bool instrumentModule(Module &M) {
  DEBUG(errs() << "Symbolizer module instrumentation\n");

  // Redirect calls to external functions to the corresponding wrappers and
  // rename internal functions.
  for (auto &function : M.functions()) {
    auto name = function.getName();
    if (isInterceptedFunction(function))
      function.setName(name + "_symbolized");
  }

  // Insert a constructor that initializes the runtime and any globals.
  Function *ctor;
  std::tie(ctor, std::ignore) = createSanitizerCtorAndInitFunctions(
      M, kSymCtorName, "_sym_initialize", {}, {});
  appendToGlobalCtors(M, ctor, 0);

  return true;
}

bool canLower(const CallInst *CI) {
  const Function *Callee = CI->getCalledFunction();
  if (!Callee)
    return false;

  switch (Callee->getIntrinsicID()) {
  case Intrinsic::expect:
  case Intrinsic::ctpop:
  case Intrinsic::ctlz:
  case Intrinsic::cttz:
  case Intrinsic::prefetch:
  case Intrinsic::pcmarker:
  case Intrinsic::dbg_declare:
  case Intrinsic::dbg_label:
  case Intrinsic::annotation:
  case Intrinsic::ptr_annotation:
  case Intrinsic::assume:
#if LLVM_VERSION_MAJOR > 11
  case Intrinsic::experimental_noalias_scope_decl:
#endif
  case Intrinsic::var_annotation:
  case Intrinsic::sqrt:
  case Intrinsic::log:
  case Intrinsic::log2:
  case Intrinsic::log10:
  case Intrinsic::exp:
  case Intrinsic::exp2:
  case Intrinsic::pow:
  case Intrinsic::sin:
  case Intrinsic::cos:
  case Intrinsic::floor:
  case Intrinsic::ceil:
  case Intrinsic::trunc:
  case Intrinsic::round:
#if LLVM_VERSION_MAJOR > 10
  case Intrinsic::roundeven:
#endif
  case Intrinsic::copysign:
#if LLVM_VERSION_MAJOR < 16
  case Intrinsic::flt_rounds:
#else
  case Intrinsic::get_rounding:
#endif
  case Intrinsic::invariant_start:
  case Intrinsic::lifetime_start:
  case Intrinsic::invariant_end:
  case Intrinsic::lifetime_end:
    return true;
  default:
    return false;
  }

  llvm_unreachable("Control cannot reach here");
}

void liftInlineAssembly(CallInst *CI) {
  // TODO When we don't have to worry about the old pass manager anymore, move
  // the initialization to the pass constructor. (Currently there are two
  // passes, but only if we're on a recent enough LLVM...)

  Function *F = CI->getFunction();
  Module *M = F->getParent();
  auto triple = M->getTargetTriple();

  std::string error;
  auto target = TargetRegistry::lookupTarget(triple, error);
  if (!target) {
    errs() << "Warning: can't get target info to lift inline assembly\n";
    return;
  }

  auto cpu = F->getFnAttribute("target-cpu").getValueAsString();
  auto features = F->getFnAttribute("target-features").getValueAsString();

  std::unique_ptr<TargetMachine> TM(
      target->createTargetMachine(triple, cpu, features, TargetOptions(), {}));
  auto subTarget = TM->getSubtargetImpl(*F);
  if (subTarget == nullptr)
    return;

  auto targetLowering = subTarget->getTargetLowering();
  if (targetLowering == nullptr)
    return;

  targetLowering->ExpandInlineAsm(CI);
}

bool instrumentFunction(Function &F) {
  auto functionName = F.getName();
  if (functionName == kSymCtorName)
    return false;

  const auto &autoCfg = getAutoConcretizeConfig();
  if (!matchesAnyPattern(functionName, autoCfg.forceSymbolizePatterns)) {
    if (matchesAnyPattern(functionName, autoCfg.forceConcretizePatterns)) {
      appendAutoConcretizeReport(F, "override_concretize", 0, 0,
                                 F.getInstructionCount());
      return concretizeFunctionOutputs(F);
    }
    if (autoCfg.enabled) {
      const NonLinearAnalysis analysis = analyzeNonLinearFunction(F);
      if (analysis.shouldConcretize) {
        appendAutoConcretizeReport(F, analysis.reason, analysis.mixScore,
                                   analysis.constTableLoads,
                                   analysis.instCount);
        return concretizeFunctionOutputs(F);
      }
    }
  }

  DEBUG(errs() << "Symbolizing function ");
  DEBUG(errs().write_escaped(functionName) << '\n');

  SmallVector<Instruction *, 0> allInstructions;
  allInstructions.reserve(F.getInstructionCount());
  for (auto &I : instructions(F))
    allInstructions.push_back(&I);

  IntrinsicLowering IL(F.getParent()->getDataLayout());
  for (auto *I : allInstructions) {
    if (auto *CI = dyn_cast<CallInst>(I)) {
      if (canLower(CI)) {
        IL.LowerIntrinsicCall(CI);
      } else if (isa<InlineAsm>(CI->getCalledOperand())) {
        liftInlineAssembly(CI);
      }
    }
  }

  allInstructions.clear();
  for (auto &I : instructions(F))
    allInstructions.push_back(&I);

  Symbolizer symbolizer(*F.getParent());
  symbolizer.symbolizeFunctionArguments(F);

  for (auto &basicBlock : F)
    symbolizer.insertBasicBlockNotification(basicBlock);

  for (auto *instPtr : allInstructions)
    symbolizer.visit(instPtr);

  symbolizer.finalizePHINodes();
  symbolizer.shortCircuitExpressionUses();

  // DEBUG(errs() << F << '\n');
  assert(!verifyFunction(F, &errs()) &&
         "SymbolizePass produced invalid bitcode");

  return true;
}

} // namespace

bool SymbolizeLegacyPass::doInitialization(Module &M) {
  return instrumentModule(M);
}

bool SymbolizeLegacyPass::runOnFunction(Function &F) {
  return instrumentFunction(F);
}

#if LLVM_VERSION_MAJOR >= 13

PreservedAnalyses SymbolizePass::run(Function &F, FunctionAnalysisManager &) {
  return instrumentFunction(F) ? PreservedAnalyses::none()
                               : PreservedAnalyses::all();
}

PreservedAnalyses SymbolizePass::run(Module &M, ModuleAnalysisManager &) {
  return instrumentModule(M) ? PreservedAnalyses::none()
                             : PreservedAnalyses::all();
}

#endif
