#include "llvm/Transforms/Obfuscation/ObfuscationOptions.h"
#include "llvm/Transforms/Obfuscation/ConstantFPEncryption.h"
#include "llvm/Transforms/Obfuscation/Utils.h"
#include "llvm/Transforms/Utils/GlobalStatus.h"
#include "llvm/Transforms/IPO/Attributor.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/GlobalValue.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/IR/NoFolder.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"
#include "llvm/Support/RandomNumberGenerator.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallPtrSet.h"
#include <algorithm>

#define DEBUG_TYPE "constant-fp-encryption"

using namespace llvm;

namespace {

struct ConstantFPEncryption : public FunctionPass {
  static char         ID;
  ObfuscationOptions *ArgsOptions;

  DenseMap<Function *, SmallPtrSet<Instruction *, 16>> FunctionModifyIRs;
  std::mt19937_64                                      RNG;

  ConstantFPEncryption(ObfuscationOptions *argsOptions) : FunctionPass(ID) {
    this->ArgsOptions = argsOptions;
    uint64_t seed = 0;
    if (auto errorCode = llvm::getRandomBytes(&seed, sizeof(seed))) {
      llvm::report_fatal_error(
          StringRef("Failed to get random bytes for page table generation") +
          errorCode.message());
    }

    RNG = std::mt19937_64(seed);
  }

  StringRef getPassName() const override {
    return {"ConstantFPEncryption"};
  }

  bool doInitialization(Module &M) override {
    bool Changed = false;
    auto &Counters = taokariPassCounters("ConstantFPEncryption");
    for (auto &F : M) {
      ++Counters.Scanned;
      if (F.hasPersonalityFn()) {
        ++Counters.SkippedEH;
        continue;
      }
      if (isTaokariGeneratedHelper(F)) {
        ++Counters.SkippedNoobf;
        continue;
      }
      const auto opt = ArgsOptions->toObfuscate(ArgsOptions->cfeOpt(), &F);
      if (!opt.isEnabled()) {
        ++Counters.SkippedAnnotation;
        continue;
      }
      Changed |= expandConstantExpr(F);
      for (auto &BB : F) {
        for (auto &I : BB) {
          if (I.hasMetadata("noobf")) {
            continue;
          }
          if (I.isEHPad() || isa<AllocaInst>(&I) ||
              isa<IntrinsicInst>(&I) || isa<SwitchInst>(I) ||
              I.isAtomic()) {
            continue;
          }
          auto CI = dyn_cast<CallInst>(&I);
          auto GEP = dyn_cast<GetElementPtrInst>(&I);
          auto PHI = dyn_cast<PHINode>(&I);

          for (unsigned i = 0; i < (PHI
                                      ? PHI->getNumIncomingValues()
                                      : I.getNumOperands()); ++i) {
            if (CI && CI->isBundleOperand(i)) {
              continue;
            }
            if (GEP && (i < 2 || GEP->getSourceElementType()->isStructTy())) {
              continue;
            }
            if (PHI && isa<SwitchInst>(
                    PHI->getIncomingBlock(i)->getTerminator())) {
              continue;
            }
            Value *Opr = PHI ? PHI->getIncomingValue(i) : I.getOperand(i);
            if (isa<ConstantFP>(Opr)) {
              FunctionModifyIRs[&F].insert(&I);
              break;
            }
          }
        }
      }
    }
    return Changed;
  }

  bool runOnFunction(Function &F) override {
    auto &Counters = taokariPassCounters("ConstantFPEncryption");
    const auto opt = ArgsOptions->toObfuscate(ArgsOptions->cfeOpt(), &F);
    if (!opt.isEnabled()) {
      return false;
    }
    auto &FuncModifyIRs = FunctionModifyIRs[&F];
    if (FuncModifyIRs.empty()) {
      return false;
    }
    ++Counters.Eligible;
    // Effective minimum constant width: built-in floor (8 bits) raised by
    // the user-configured minConstSize. Narrower FP types are skipped.
    const unsigned MinBits = std::max(8u, opt.minConstSize());
    // See ConstantIntEncryption: the volatile runtime seed is unsafe across a
    // setjmp/longjmp boundary, so functions calling a returnsTwice function
    // (setjmp/getcontext) fall back to a static seed.
    const bool CallsReturnsTwice = functionParticipatesInNonLocalJump(F);
    const bool UseRuntimeSeed = opt.level() >= 2 && !CallsReturnsTwice;
    AllocaInst *SeedCache = UseRuntimeSeed
                                 ? createConstantSeedCache(F, RNG,
                                                           opt.volatileSeed())
                                 : nullptr;

    // Count constant occurrences for deduplication
    DenseMap<ConstantFP *, unsigned> ConstUseCount;
    for (auto I : FuncModifyIRs) {
      if (I->hasMetadata("noobf"))
        continue;
      auto CI = dyn_cast<CallInst>(I);
      auto GEP = dyn_cast<GetElementPtrInst>(I);
      auto PHI = dyn_cast<PHINode>(I);
      for (unsigned i = 0; i < I->getNumOperands(); ++i) {
        if (CI && CI->isBundleOperand(i))
          continue;
        if (GEP && i < 2)
          continue;
        if (auto CFP = dyn_cast<ConstantFP>(I->getOperand(i))) {
          if (PHI &&
              isa<SwitchInst>(PHI->getIncomingBlock(i)->getTerminator()))
            continue;
          ConstUseCount[CFP]++;
        }
      }
    }

    // Pre-encrypt duplicate constants at function entry to avoid
    // creating redundant GlobalVariables and decrypt sequences
    DenseMap<ConstantFP *, AllocaInst *> DedupCache;
    auto &EntryBB = F.getEntryBlock();
    Instruction *AllocaInsertPt = &*EntryBB.begin();
    for (auto &KV : ConstUseCount) {
      if (KV.second <= 1)
        continue;
      auto *CFP = KV.first;
      auto *Ty = CFP->getType();
      auto BitWidth = Ty->getPrimitiveSizeInBits().getFixedValue();
      if (BitWidth < MinBits)
        continue;
      IRBuilder<NoFolder> AIB(AllocaInsertPt);
      DedupCache[CFP] = AIB.CreateAlloca(Ty, nullptr);
    }

    if (!DedupCache.empty()) {
      Instruction *DecryptPt = nullptr;
      for (auto &I : EntryBB) {
        if (!isa<AllocaInst>(&I)) {
          DecryptPt = &I;
          break;
        }
      }
      if (!DecryptPt)
        DecryptPt = EntryBB.getTerminator();
      for (auto &KV : DedupCache) {
        Value *Dec = encryptConstant(KV.first, DecryptPt, RNG, opt.level(),
                                     SeedCache, opt.volatileSeed(),
                                     opt.constDecryptorMBA());
        IRBuilder<NoFolder> SIB(DecryptPt);
        auto *Store = SIB.CreateAlignedStore(Dec, KV.second, Align{1}, true);
        Store->setMetadata("noobf", MDNode::get(F.getContext(), {}));
      }
    }

    for (auto I : FuncModifyIRs) {
      if (I->hasMetadata("noobf"))
        continue;
      auto CI = dyn_cast<CallInst>(I);
      auto GEP = dyn_cast<GetElementPtrInst>(I);
      auto PHI = dyn_cast<PHINode>(I);

      SmallDenseMap<BasicBlock *, Value *, 4> DecryptedIncoming;
      for (unsigned i = 0; i < I->getNumOperands(); ++i) {
        if (CI && CI->isBundleOperand(i)) {
          continue;
        }
        if (GEP && i < 2) {
          continue;
        }
        Value *Opr = I->getOperand(i);
        if (auto CFP = dyn_cast<ConstantFP>(Opr)) {
          if (PHI && isa<
                SwitchInst>(PHI->getIncomingBlock(i)->getTerminator())) {
            continue;
          }

          Instruction *InsertPoint = I;
          Value **Incoming = nullptr;
          if (PHI) {
            BasicBlock *Pred = PHI->getIncomingBlock(i);
            auto [It, Inserted] = DecryptedIncoming.try_emplace(Pred, nullptr);
            if (!Inserted) {
              PHI->setIncomingValue(i, It->second);
              continue;
            }
            Incoming = &It->second;
            InsertPoint = Pred->getTerminator();
          }
          Value *CipherConstant;
          auto CacheIt = DedupCache.find(CFP);
          if (CacheIt != DedupCache.end()) {
            IRBuilder<NoFolder> IRB(InsertPoint);
            CipherConstant = IRB.CreateAlignedLoad(
                CFP->getType(), CacheIt->second, Align{1}, true);
          } else {
            CipherConstant = encryptConstant(CFP, InsertPoint, RNG,
                                             opt.level(), SeedCache,
                                             opt.volatileSeed(),
                                             opt.constDecryptorMBA());
          }
          if (PHI) {
            *Incoming = CipherConstant;
            PHI->setIncomingValue(i, CipherConstant);
          } else {
            I->setOperand(i, CipherConstant);
          }
        }
      }
    }
    ++Counters.Rewritten;
    return true;
  }
};
} // anonymous namespace

char ConstantFPEncryption::ID = 0;

FunctionPass *llvm::createConstantFPEncryptionPass(
    ObfuscationOptions *argsOptions) {
  return new ConstantFPEncryption(argsOptions);
}

INITIALIZE_PASS(ConstantFPEncryption, "cfe",
                "Enable IR Constant FP Encryption", false, false)
