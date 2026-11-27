#include "llvm/Transforms/Obfuscation/StringEncryption.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/Analysis/AssumptionCache.h"
#include "llvm/Analysis/CaptureTracking.h"
#include "llvm/Analysis/ValueTracking.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/EHPersonalities.h"
#include "llvm/IR/GlobalValue.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/NoFolder.h"
#include "llvm/Support/RandomNumberGenerator.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Transforms/IPO/Attributor.h"
#include "llvm/Transforms/Obfuscation/ObfuscationOptions.h"
#include "llvm/Transforms/Obfuscation/Utils.h"
#include "llvm/Transforms/Utils/BasicBlockUtils.h"
#include "llvm/Transforms/Utils/CodeExtractor.h"
#include "llvm/Transforms/Utils/GlobalStatus.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"
#include <algorithm>
#include <limits>
#include <optional>
#include <set>
#include <utility>

#define DEBUG_TYPE "string-encryption"

using namespace llvm;

// MBA addition helper lives in Utils.cpp (non-static so ConstantInt/FP and
// String decryptors all share one implementation). Forward-declared here to
// avoid pulling NoFolder into the public Utils.h header.
namespace llvm {
Value *buildMBAAdd(IRBuilder<NoFolder> &IRB, Value *A, Value *B,
                   const Twine &Name, uint64_t Salt);
} // namespace llvm

// Number of distinct decryptor loop shapes the polymorphic decryptor builder
// cycles through per build. Higher = more variance across builds, but each
// extra variant is a fresh private function that bloats the binary, so this
// stays small.
static constexpr unsigned DecryptorVariantCount = 4;

namespace {

// Mark an instruction/module-global as off-limits for downstream obfuscation
// passes. Mirrors the private helper used in Utils.cpp.
static void markNoObf(Value *V) {
  if (auto *I = dyn_cast<Instruction>(V))
    I->setMetadata("noobf", MDNode::get(I->getContext(), {}));
}

// CreateCall needs a FunctionType alongside the callee pointer when the callee
// is a plain Value (the indirect path). This wraps the lookup so call sites
// stay uniform: direct callee uses the FunctionCallee overload, indirect
// callee passes the function type explicitly.
static CallInst *createDecryptorCall(IRBuilder<> &IRB, Value *Callee,
                                     Function *DecFunc,
                                     ArrayRef<Value *> Args) {
  if (Callee == DecFunc)
    return IRB.CreateCall(DecFunc, Args);
  return IRB.CreateCall(DecFunc->getFunctionType(), Callee, Args);
}

// CSE helper fortification: the pipeline skip-net exempts the cse helpers by
// name for every FunctionPass, so their only body coverage is what is baked
// here at creation. The transforms are FunctionOutlining's fortress trio
// (layer split + token dispatcher, token-integrity gate, fake call edge)
// adapted to the helper shapes. Decoration markers per helper: an
// <name>.ic.tok token global, an <name>.ic.junk unreachable guard block plus
// an <name>.ic.real body block, and a decoy call edge into an opaque
// __taokari_sh_ function. Helper names stay untouched (the L1 verifier and
// the decslot resolution match them).
static std::string fortShardName(std::mt19937_64 &RNG) {
  std::string S;
  raw_string_ostream OS(S);
  OS << "__taokari_sh_" << format_hex_no_prefix(RNG(), 12, false);
  OS.flush();
  return S;
}

static uint64_t fortNextNonZero(std::mt19937_64 &RNG) {
  uint64_t K = RNG();
  while (!K)
    K = RNG();
  return K;
}

static bool helperIsFortified(const Function &F) {
  for (const BasicBlock &BB : F)
    if (BB.getName().contains(".ic.junk"))
      return true;
  return false;
}

static Function *fortEmitDecoy(Module &M, FunctionType *FTy,
                               std::mt19937_64 &RNG) {
  auto *Fake = Function::Create(FTy, GlobalValue::InternalLinkage,
                                fortShardName(RNG), M);
  Fake->addFnAttr(Attribute::NoInline);
  Fake->addFnAttr(
      Attribute::getWithUWTableKind(M.getContext(), UWTableKind::Sync));
  BasicBlock *BB = BasicBlock::Create(M.getContext(), "entry", Fake);
  IRBuilder<> B(BB);
  Type *RetTy = FTy->getReturnType();
  if (RetTy->isVoidTy())
    B.CreateRetVoid();
  else
    B.CreateRet(Constant::getNullValue(RetTy));
  appendToCompilerUsed(M, {Fake});
  return Fake;
}

static void fortAddIntegrityGate(Function &F, std::mt19937_64 &RNG) {
  Module &M = *F.getParent();
  auto &Ctx = F.getContext();
  auto *I64 = Type::getInt64Ty(Ctx);
  uint64_t Token = fortNextNonZero(RNG);
  uint64_t Salt = fortNextNonZero(RNG);

  auto *TokenGV = new GlobalVariable(M, I64, false,
                                     GlobalValue::PrivateLinkage,
                                     ConstantInt::get(I64, Token),
                                     F.getName() + ".ic.tok");
  TokenGV->setAlignment(Align(8));

  BasicBlock &Entry = F.getEntryBlock();
  Instruction *RealStart = &Entry.front();
  for (Instruction &I : Entry) {
    if (isa<AllocaInst>(&I) || I.isDebugOrPseudoInst())
      continue;
    RealStart = &I;
    break;
  }
  BasicBlock *Real =
      Entry.splitBasicBlock(RealStart->getIterator(), F.getName() + ".ic.real");
  BasicBlock *Junk =
      BasicBlock::Create(Ctx, F.getName() + ".ic.junk", &F, Real);

  Instruction *OldTerm = Entry.getTerminator();
  IRBuilder<> B(OldTerm);
  Value *A = B.CreateAlignedLoad(I64, TokenGV, Align(8), true, "ic.a");
  Value *Bv = B.CreateAlignedLoad(I64, TokenGV, Align(8), true, "ic.b");
  auto *SaltC = ConstantInt::get(I64, Salt);
  Value *L = B.CreateXor(A, SaltC, "ic.l");
  Value *R = B.CreateXor(Bv, SaltC, "ic.r");
  Value *Pred = B.CreateICmpEQ(L, R, "ic.p");
  B.CreateCondBr(Pred, Real, Junk);
  OldTerm->eraseFromParent();

  IRBuilder<> J(Junk);
  // A side-effecting re-arm keeps the junk block alive: the post-pipeline
  // SimplifyCFG cleanup folds an empty unreachable successor into an assume.
  Value *Rearm = J.CreateAlignedLoad(I64, TokenGV, Align(8), true, "ic.rl");
  J.CreateAlignedStore(Rearm, TokenGV, Align(8), true);
  J.CreateUnreachable();
  appendToCompilerUsed(M, {TokenGV});
}

static void fortAddFakeCallEdge(Module &M, Function &F,
                                std::mt19937_64 &RNG) {
  Function *Fake = fortEmitDecoy(M, F.getFunctionType(), RNG);
  BasicBlock &Entry = F.getEntryBlock();
  IRBuilder<> B(&Entry, Entry.getFirstInsertionPt());
  SmallVector<Value *, 8> Args;
  for (Argument &A : F.args())
    Args.push_back(&A);
  B.CreateCall(Fake, Args);
}

static bool fortHasOutlinableTail(BasicBlock &BB) {
  if (BB.empty() || BB.isEHPad())
    return false;
  if (isa<PHINode>(BB.begin()))
    return false;
  auto *Term = BB.getTerminator();
  if (!Term)
    return false;
  if (auto *Br = dyn_cast<BranchInst>(Term)) {
    if (!Br->isUnconditional())
      return false;
  } else if (!isa<ReturnInst>(Term)) {
    return false;
  }
  uint32_t Size = 0;
  for (Instruction &I : BB) {
    if (I.isTerminator() || I.isDebugOrPseudoInst())
      continue;
    ++Size;
  }
  return Size >= 4;
}

static void fortWrapWithDispatcher(Module &M, Function &Parent,
                                   Function *Sub, std::mt19937_64 &RNG) {
  CallInst *CallToSub = nullptr;
  for (BasicBlock &BB : Parent)
    for (Instruction &I : BB)
      if (auto *CI = dyn_cast<CallInst>(&I))
        if (CI->getCalledFunction() == Sub && !CallToSub)
          CallToSub = CI;
  if (!CallToSub)
    return;

  auto &Ctx = M.getContext();
  auto *I32 = Type::getInt32Ty(Ctx);
  auto *FTy = Sub->getFunctionType();
  Function *Fake = fortEmitDecoy(M, FTy, RNG);

  SmallVector<Type *, 8> DispArgTys;
  DispArgTys.push_back(I32);
  for (Type *Ty : FTy->params())
    DispArgTys.push_back(Ty);
  auto *DispFTy =
      FunctionType::get(FTy->getReturnType(), DispArgTys, false);
  auto *Disp = Function::Create(DispFTy, GlobalValue::InternalLinkage,
                                fortShardName(RNG), M);
  Disp->addFnAttr(Attribute::NoInline);
  Disp->addFnAttr(Attribute::getWithUWTableKind(Ctx, UWTableKind::Sync));
  BasicBlock *DispEntry = BasicBlock::Create(Ctx, "entry", Disp);
  BasicBlock *RealBB = BasicBlock::Create(Ctx, "real", Disp);
  BasicBlock *FakeBB = BasicBlock::Create(Ctx, "fake", Disp);

  Argument *TokenArg = Disp->getArg(0);
  uint32_t RealToken = RNG() & 0xffff;
  IRBuilder<> DE(DispEntry);
  Value *DPred =
      DE.CreateICmpEQ(TokenArg, ConstantInt::get(I32, RealToken), "disp.tok");
  DE.CreateCondBr(DPred, RealBB, FakeBB);

  IRBuilder<> RB(RealBB);
  SmallVector<Value *, 8> RealArgs;
  for (unsigned A = 1; A < Disp->arg_size(); ++A)
    RealArgs.push_back(Disp->getArg(A));
  Value *RealRes = RB.CreateCall(Sub, RealArgs);
  if (FTy->getReturnType()->isVoidTy())
    RB.CreateRetVoid();
  else
    RB.CreateRet(RealRes);

  IRBuilder<> FKB(FakeBB);
  SmallVector<Value *, 8> FakeArgs(RealArgs);
  Value *FakeRes = FKB.CreateCall(Fake, FakeArgs);
  if (FTy->getReturnType()->isVoidTy())
    FKB.CreateRetVoid();
  else
    FKB.CreateRet(FakeRes);
  appendToCompilerUsed(M, {Disp});

  SmallVector<Value *, 8> NewArgs;
  NewArgs.push_back(ConstantInt::get(I32, RealToken));
  for (unsigned A = 0; A < CallToSub->arg_size(); ++A)
    NewArgs.push_back(CallToSub->getArgOperand(A));
  IRBuilder<> CB(CallToSub);
  CallInst *NewCall = CB.CreateCall(Disp, NewArgs, CallToSub->getName());
  NewCall->setCallingConv(CallToSub->getCallingConv());
  CallToSub->replaceAllUsesWith(NewCall);
  CallToSub->eraseFromParent();
}

static void fortSplitIntoLayers(Function &F, std::mt19937_64 &RNG) {
  BasicBlock *Best = nullptr;
  uint32_t BestSize = 0;
  for (BasicBlock &BB : F) {
    if (!fortHasOutlinableTail(BB))
      continue;
    uint32_t S = 0;
    for (Instruction &I : BB) {
      if (I.isTerminator() || I.isDebugOrPseudoInst())
        continue;
      ++S;
    }
    if (S > BestSize) {
      BestSize = S;
      Best = &BB;
    }
  }
  if (!Best)
    return;
  BasicBlock *BB = Best;

  Instruction *Anchor = nullptr;
  Instruction *SplitPt = nullptr;
  for (Instruction &I : *BB) {
    if (I.isTerminator() || I.isDebugOrPseudoInst() || isa<AllocaInst>(&I))
      continue;
    if (!Anchor) {
      Anchor = &I;
      continue;
    }
    SplitPt = &I;
    break;
  }
  if (!SplitPt)
    return;

  DominatorTree DT(F);
  AssumptionCache AC(F);
  CodeExtractorAnalysisCache CEAC(F);
  BasicBlock *Tail =
      SplitBlock(BB, SplitPt, &DT, nullptr, nullptr,
                 BB->getName() + ".layer.tail");
  if (!Tail)
    return;

  SmallVector<BasicBlock *, 1> Blocks{Tail};
  CodeExtractor Ext(Blocks, &DT, false, nullptr, nullptr, &AC, false, false,
                    nullptr, ".layer", false);
  if (!Ext.isEligible()) {
    MergeBlockIntoPredecessor(Tail, nullptr, nullptr, nullptr, nullptr, false,
                              &DT);
    return;
  }
  Function *Sub = Ext.extractCodeRegion(CEAC);
  if (!Sub) {
    if (Tail->getParent())
      MergeBlockIntoPredecessor(Tail, nullptr, nullptr, nullptr, nullptr,
                                false, &DT);
    return;
  }
  Sub->setLinkage(GlobalValue::InternalLinkage);
  Sub->addFnAttr(Attribute::NoInline);
  Sub->addFnAttr(
      Attribute::getWithUWTableKind(Sub->getContext(), UWTableKind::Sync));
  Sub->setName(fortShardName(RNG));

  fortWrapWithDispatcher(*F.getParent(), F, Sub, RNG);
}

static void fortifyCseHelper(Module &M, Function &F, std::mt19937_64 &RNG) {
  if (F.isDeclaration() || F.empty() || helperIsFortified(F))
    return;
  fortSplitIntoLayers(F, RNG);
  fortAddIntegrityGate(F, RNG);
  fortAddFakeCallEdge(M, F, RNG);
}

static uint32_t deriveStringMix(uint32_t BuildNonce, unsigned Shift,
                                uint32_t Mask) {
  return ((BuildNonce >> Shift) & Mask) | 1u;
}

static StringRef stripLibcName(StringRef N) {
  if (N.starts_with("\01"))
    N = N.drop_front();
  if (N.starts_with("__imp_"))
    N = N.drop_front(6);
  if (N.starts_with("_"))
    N = N.drop_front();
  return N;
}

static bool isKnownNonCapturingStringFn(Function *F) {
  if (!F || !F->hasName())
    return false;
  StringRef N = stripLibcName(F->getName());
  if (N.starts_with("llvm.memcpy") || N.starts_with("llvm.memmove") ||
      N.starts_with("llvm.memset") || N.starts_with("llvm.memcmp"))
    return true;
  // strtol/strtoul are intentionally absent: endptr may retain an input alias.
  return N == "printf" || N == "puts" || N == "fputs" || N == "fprintf" ||
         N == "sprintf" || N == "snprintf" || N == "vprintf" ||
         N == "strlen" || N == "strcmp" || N == "strncmp" ||
         N == "strcasecmp" || N == "strcpy" || N == "strncpy" ||
         N == "strcat" || N == "strncat" || N == "strchr" || N == "strrchr" ||
         N == "strstr" || N == "strpbrk" || N == "memcmp" || N == "memcpy" ||
         N == "memmove" || N == "memset" || N == "memchr" || N == "atoi" ||
         N == "atol" || N == "atoll" ||
         N == "sscanf" || N == "perror" || N == "fopen" || N == "freopen" ||
         N == "stdio_common_vfprintf" || N == "stdio_common_vsprintf";
}

static bool callAllowsTemporary(CallBase &CB, Value *GV) {
  if (Function *Callee = CB.getCalledFunction()) {
    if (isKnownNonCapturingStringFn(Callee))
      return true;
  }
  for (unsigned i = 0, e = CB.arg_size(); i != e; ++i) {
    if (CB.getArgOperand(i) != GV)
      continue;
    if (!CB.doesNotCapture(i))
      return false;
  }
  return true;
}

static bool resultMayEscapeFunction(Instruction &Inst) {
  // Follow derived pointers as well as direct returns/stores. A GEP feeding
  // another GEP or a capturing call must retain the global's lifetime.
  if (Inst.getType()->isPointerTy())
    return PointerMayBeCaptured(&Inst, /*ReturnCaptures=*/true);
  for (User *U : Inst.users()) {
    if (isa<ReturnInst>(U))
      return true;
    if (auto *SI = dyn_cast<StoreInst>(U)) {
      Value *Obj = getUnderlyingObject(SI->getPointerOperand());
      if (!isa<AllocaInst>(Obj))
        return true;
    }
  }
  return false;
}

static bool useAllowsFunctionLocalTemporary(Instruction &Inst, Value *GV) {
  if (isa<ReturnInst>(&Inst) || isa<SelectInst>(&Inst) || isa<PHINode>(&Inst))
    return false;
  if (resultMayEscapeFunction(Inst))
    return false;
  // Even a local pointer slot may be loaded and returned or captured later.
  // A store alone does not prove the literal's lifetime is function-local.
  if (isa<StoreInst>(&Inst))
    return false;
  // Address observations must keep the original shared storage identity.
  // Separate temporary buffers would make repeated ptrtoint/comparison uses
  // of the same literal disagree even while every buffer is still live.
  if (isa<LoadInst>(&Inst) || isa<GetElementPtrInst>(&Inst) ||
      isa<BitCastInst>(&Inst) || isa<AddrSpaceCastInst>(&Inst))
    return true;
  if (auto *CB = dyn_cast<CallBase>(&Inst))
    return callAllowsTemporary(*CB, GV);
  return false;
}

static bool canScrubImmediatelyAfter(Instruction &Inst, Value *OutBuf) {
  // Non-capturing calls can still return an alias (strchr, memchr, or a
  // captures(ret: ...) argument). Its scalar users may encode a pointer,
  // rather than finish reading it. Keep it live through the deferred scrub.
  if (Inst.getType()->isPointerTy())
    return false;
  if (isa<LoadInst>(&Inst) || isa<CmpInst>(&Inst) ||
      isa<AtomicRMWInst>(&Inst) || isa<AtomicCmpXchgInst>(&Inst))
    return true;
  auto *CB = dyn_cast<CallBase>(&Inst);
  if (!CB || CB->isTerminator())
    return false;
  if (Function *Callee = CB->getCalledFunction()) {
    if (isKnownNonCapturingStringFn(Callee))
      return true;
  }
  for (unsigned i = 0, e = CB->arg_size(); i != e; ++i) {
    if (CB->getArgOperand(i) != OutBuf)
      continue;
    if (!CB->doesNotCapture(i))
      return false;
  }
  return true;
}

struct StringEncryption : public ModulePass {
  static char ID;

  struct CSPEntry {
    CSPEntry()
        : ID(0), Offset(0), EncGapBytes(0), DecGV(nullptr), DecStatus(nullptr),
          PendingStatus(0), DoneStatus(0), IsUTF16(false), PoolIndex(0),
          SrcGV(nullptr), AncGV(nullptr), AncStatus(nullptr) {}

    unsigned ID;
    unsigned Offset;
    unsigned EncGapBytes;
    GlobalVariable *DecGV;
    GlobalVariable *DecStatus; // is decrypted or not
    uint32_t PendingStatus;
    uint32_t DoneStatus;
    // for 8-bit strings
    std::vector<uint8_t> Data;
    std::vector<uint8_t> EncKey;
    // for 16-bit strings (UTF-16)
    bool IsUTF16;
    std::vector<uint16_t> Data16;
    std::vector<uint16_t> EncKey16;
    // L3: which shard pool this entry was emitted into.
    unsigned PoolIndex;
    GlobalVariable *SrcGV;
    // Stable always-plaintext image other globals' initializers point at;
    // decrypted once by the module ctor, independent of DecGV scrubbing.
    GlobalVariable *AncGV;
    GlobalVariable *AncStatus;
  };

  struct CSUser {
    CSUser(Type *ETy, GlobalVariable *User, GlobalVariable *NewGV)
        : Ty(ETy), GV(User), DecGV(NewGV), DecStatus(nullptr), PendingStatus(0),
          DoneStatus(0), InitFunc(nullptr) {}

    Type *Ty;
    GlobalVariable *GV;
    GlobalVariable *DecGV;
    GlobalVariable *DecStatus; // is decrypted or not
    uint32_t PendingStatus;
    uint32_t DoneStatus;
    Function *InitFunc; // InitFunc will use decryted string to initialize DecGV
  };

  ObfuscationOptions *ArgsOptions;
  std::mt19937_64 RNG;
  std::vector<CSPEntry *> ConstantStringPool;
  DenseMap<GlobalVariable *, CSPEntry *> CSPEntryMap;
  DenseMap<GlobalVariable *, CSUser *> CSUserMap;
  // L3: the encrypted pool may be split across multiple globals.
  SmallVector<GlobalVariable *, 4> EncryptedStringTables;
  GlobalVariable *EncryptedStringTable = nullptr; // backwards-compat single
  // L3: page-table indirection over the pool globals (stringPageTableAccess).
  SmallVector<GlobalVariable *, 4> PoolPageTable;
  DenseMap<Constant *, unsigned> PoolPageIndex;
  DenseMap<Constant *, uint64_t> PoolPageKeys;
  uint64_t PoolPtrEncKey = 0;
  // L3: opaque callee slots (stringDecryptorIndirectCall).
  DenseMap<Function *, GlobalVariable *> DecryptorSlots;
  Function *SharedDecFuncI8 = nullptr;
  Function *SharedDecFuncI16 = nullptr;
  Function *SharedScrubFuncI8 = nullptr;
  Function *SharedScrubFuncI16 = nullptr;
  std::set<GlobalVariable *> MaybeDeadGlobalVars;
  // Anchored entries whose image global some other global's initializer now
  // references; all are decrypted by the module ctor.
  SmallVector<CSPEntry *, 4> AnchorImages;
  uint32_t BuildNonce = 0;
  // L3 fortress knobs resolved once per module (cse level >= 3).
  bool UseDecryptorMBA = false;
  bool UseDecryptorFlattening = false;
  bool UseDecryptorIndirectCall = false;
  bool UseShardedPool = false;
  bool UseFakePools = false;
  bool UsePageTableAccess = false;
  bool UseDelayedDecrypt = false;

  StringEncryption(ObfuscationOptions *argsOptions) : ModulePass(ID) {
    this->ArgsOptions = argsOptions;
    initializeStringEncryptionPass(*PassRegistry::getPassRegistry());
    uint64_t seed = 0;
    if (auto errorCode = llvm::getRandomBytes(&seed, sizeof(seed))) {
      llvm::report_fatal_error(
          StringRef("Failed to get random bytes for page table generation") +
          errorCode.message());
    }

    RNG = std::mt19937_64(seed);
  }

  bool doFinalization(Module &) override {
    for (CSPEntry *Entry : ConstantStringPool) {
      delete (Entry);
    }
    for (auto &I : CSUserMap) {
      CSUser *User = I.second;
      delete (User);
    }
    ConstantStringPool.clear();
    CSPEntryMap.clear();
    CSUserMap.clear();
    MaybeDeadGlobalVars.clear();
    AnchorImages.clear();
    return false;
  }

  StringRef getPassName() const override { return {"StringEncryption"}; }

  bool runOnModule(Module &M) override;
  static bool isValidToEncrypt(GlobalVariable *GV);
  bool processConstantStringUse(Function *F);
  void deleteUnusedGlobalVariable();
  static Function *buildSharedDecryptFunction(Module *M, bool IsUTF16,
                                              unsigned Variant,
                                              bool UseDecryptorMBA,
                                              bool UseFlattening,
                                              uint32_t BuildNonce);
  static Function *buildSharedScrubFunction(Module *M, bool IsUTF16);
  Function *buildInitFunction(Module *M, const CSUser *User);
  uint32_t getRandomStatusValue();
  uint8_t mixKey8(uint8_t Key, uint32_t KeyIndex, uint32_t Position,
                  const CSPEntry *Entry) const;
  uint16_t mixKey16(uint16_t Key, uint32_t KeyIndex, uint32_t Position,
                    const CSPEntry *Entry) const;
  bool shouldSkipString(ArrayRef<uint8_t> Data) const;
  bool shouldSkipString(ArrayRef<uint16_t> Data) const;
  template <typename T>
  void getRandomBytes(std::vector<T> &Bytes, uint32_t MinSize,
                      uint32_t MaxSize);
  void lowerGlobalConstant(Constant *CV, IRBuilder<> &IRB, Value *Ptr,
                           Type *Ty);
  void lowerGlobalConstantStruct(ConstantStruct *CS, IRBuilder<> &IRB,
                                 Value *Ptr, Type *Ty);
  void lowerGlobalConstantArray(ConstantArray *CA, IRBuilder<> &IRB, Value *Ptr,
                                Type *Ty);
  // L3 helpers.
  void emitShardedPools(Module &M);
  GlobalVariable *emitFakePool(Module &M, ArrayRef<uint8_t> Bytes,
                               const Twine &Name);
  Value *resolvePoolBase(IRBuilder<> &IRB, unsigned PoolIndex, bool UnsafeNLJ);
  Value *resolveDecryptorCallee(IRBuilder<> &IRB, Function *DecFunc,
                                bool UnsafeNLJ);
  // Convert the decryptor's natural CFG into a switch dispatcher. The body is
  // tiny and acyclic (one loop), so the rewrite is local and safe.
  static void flattenDecryptor(Function &F, uint32_t BuildNonce);
  // Anchored-plaintext rewriting: point surviving anchors' initializers at
  // per-entry image globals and decrypt those images from a module ctor.
  Constant *rewriteAnchorConstant(Constant *C, Module &M);
  bool rewriteAnchoredGlobals(Module &M,
                              SmallPtrSetImpl<GlobalVariable *> &Anchors);
  void emitAnchorInitCtor(Module &M);
};

} // anonymous namespace

char StringEncryption::ID = 0;

bool StringEncryption::runOnModule(Module &M) {
  SmallPtrSet<GlobalVariable *, 16> ConstantStringUsers;

  // Resolve Fortress knobs once. Level >= 3 fires the whole tier (matching
  // the CIE pool auto-enable); explicit keys also compose at lower levels.
  // A knob bit cannot distinguish explicit false from unset, so level >= 3
  // overrides it.
  const bool Fortress = ArgsOptions->cseOpt()->level() >= 3;
  UseDecryptorMBA = ArgsOptions->cseOpt()->stringDecryptorMBA() || Fortress;
  UseDecryptorFlattening =
      ArgsOptions->cseOpt()->stringDecryptorFlattening() || Fortress;
  UseDecryptorIndirectCall =
      ArgsOptions->cseOpt()->stringDecryptorIndirectCall() || Fortress;
  UseShardedPool = ArgsOptions->cseOpt()->stringShardedPool() || Fortress;
  UseFakePools = ArgsOptions->cseOpt()->stringFakePools() || Fortress;
  UsePageTableAccess =
      ArgsOptions->cseOpt()->stringPageTableAccess() || Fortress;
  UseDelayedDecrypt =
      ArgsOptions->cseOpt()->stringDelayedDecrypt() || Fortress;

  // collect all c strings

  LLVMContext &Ctx = M.getContext();
  BuildNonce = getRandomStatusValue();
  for (GlobalVariable &GV : M.globals()) {
    if (!GV.isConstant() || !GV.hasInitializer() ||
        GV.hasDLLExportStorageClass() || GV.isDLLImportDependent()) {
      continue;
    }
    Constant *Init = GV.getInitializer();
    if (Init == nullptr)
      continue;
    if (ConstantDataSequential *CDS = dyn_cast<ConstantDataSequential>(Init)) {
      if (CDS->isCString() || isNulPaddedCharArray(CDS)) {
        StringRef Data = CDS->getRawDataValues();
        std::vector<uint8_t> PlainData;
        PlainData.reserve(Data.size());
        for (unsigned i = 0; i < Data.size(); ++i) {
          PlainData.push_back(static_cast<uint8_t>(Data[i]));
        }
        if (shouldSkipString(PlainData)) {
          continue;
        }
        CSPEntry *Entry = new CSPEntry();
        Entry->IsUTF16 = false;
        Entry->Data = std::move(PlainData);
        Entry->ID = static_cast<unsigned>(ConstantStringPool.size());
        Entry->PendingStatus = getRandomStatusValue();
        do {
          Entry->DoneStatus = getRandomStatusValue();
        } while (Entry->DoneStatus == Entry->PendingStatus);
        Constant *ZeroInit = Constant::getNullValue(CDS->getType());
        Constant *StatusInit =
            ConstantInt::get(Type::getInt32Ty(Ctx), Entry->PendingStatus);
        GlobalVariable *DecGV = new GlobalVariable(
            M, CDS->getType(), false, GlobalValue::PrivateLinkage, ZeroInit,
            "dec" + Twine::utohexstr(Entry->ID) + GV.getName());
        GlobalVariable *DecStatus = new GlobalVariable(
            M, Type::getInt32Ty(Ctx), false, GlobalValue::PrivateLinkage,
            StatusInit,
            "dec_status_" + Twine::utohexstr(Entry->ID) + GV.getName());
        DecGV->setAlignment(GV.getAlign());
        Entry->DecGV = DecGV;
        Entry->DecStatus = DecStatus;
        Entry->SrcGV = &GV;
        ConstantStringPool.push_back(Entry);
        CSPEntryMap[&GV] = Entry;
        collectConstantStringUser(&GV, ConstantStringUsers);
      } else {
        // treat arrays of i16 as UTF-16 constant strings
        Type *EltTy = CDS->getElementType();
        if (EltTy->isIntegerTy(16)) {
          unsigned NumElems = CDS->getNumElements();
          std::vector<uint16_t> PlainData;
          PlainData.reserve(NumElems);
          for (unsigned i = 0; i < NumElems; ++i) {
            // getElementAsInteger returns uint64_t, safe to cast to uint16_t
            uint64_t v = CDS->getElementAsInteger(i);
            PlainData.push_back(static_cast<uint16_t>(v));
          }
          if (shouldSkipString(PlainData)) {
            continue;
          }
          CSPEntry *Entry = new CSPEntry();
          Entry->IsUTF16 = true;
          Entry->Data16 = std::move(PlainData);
          Entry->ID = static_cast<unsigned>(ConstantStringPool.size());
          Entry->PendingStatus = getRandomStatusValue();
          do {
            Entry->DoneStatus = getRandomStatusValue();
          } while (Entry->DoneStatus == Entry->PendingStatus);
          Constant *ZeroInit = Constant::getNullValue(CDS->getType());
          Constant *StatusInit =
              ConstantInt::get(Type::getInt32Ty(Ctx), Entry->PendingStatus);
          GlobalVariable *DecGV = new GlobalVariable(
              M, CDS->getType(), false, GlobalValue::PrivateLinkage, ZeroInit,
              "dec" + Twine::utohexstr(Entry->ID) + GV.getName());
          GlobalVariable *DecStatus = new GlobalVariable(
              M, Type::getInt32Ty(Ctx), false, GlobalValue::PrivateLinkage,
              StatusInit,
              "dec_status_" + Twine::utohexstr(Entry->ID) + GV.getName());
          DecGV->setAlignment(GV.getAlign());
          Entry->DecGV = DecGV;
          Entry->DecStatus = DecStatus;
          Entry->SrcGV = &GV;
          ConstantStringPool.push_back(Entry);
          CSPEntryMap[&GV] = Entry;
          collectConstantStringUser(&GV, ConstantStringUsers);
        }
      }
    }
  }

  if (ConstantStringPool.empty()) {
    return false;
  }

  // encrypt those strings, build corresponding decrypt function
  bool hasI8Strings = false, hasI16Strings = false;
  for (CSPEntry *Entry : ConstantStringPool) {
    if (Entry->IsUTF16)
      hasI16Strings = true;
    else
      hasI8Strings = true;
  }
  // L3: per-build polymorphic decryptor variant. The variant index is derived
  // from the build nonce so the same secret+config yields a deterministic
  // shape across both compile and re-emission, while different builds vary.
  const unsigned I8Variant =
      UseDecryptorFlattening
          ? (DecryptorVariantCount + (BuildNonce >> 4) % 2)
          : ((BuildNonce >> 4) % DecryptorVariantCount);
  const unsigned I16Variant =
      UseDecryptorFlattening
          ? (DecryptorVariantCount + (BuildNonce >> 6) % 2)
          : ((BuildNonce >> 6) % DecryptorVariantCount);
  if (hasI8Strings) {
    SharedDecFuncI8 = buildSharedDecryptFunction(
        &M, false, I8Variant, UseDecryptorMBA, UseDecryptorFlattening,
        BuildNonce);
    fortifyCseHelper(M, *SharedDecFuncI8, RNG);
  }
  if (hasI16Strings) {
    SharedDecFuncI16 =
        buildSharedDecryptFunction(&M, true, I16Variant, UseDecryptorMBA,
                                   UseDecryptorFlattening, BuildNonce);
    fortifyCseHelper(M, *SharedDecFuncI16, RNG);
  }
  if (ArgsOptions->cseOpt()->stringReencryptAfterUse() || UseDelayedDecrypt) {
    if (hasI8Strings) {
      SharedScrubFuncI8 = buildSharedScrubFunction(&M, false);
      fortifyCseHelper(M, *SharedScrubFuncI8, RNG);
    }
    if (hasI16Strings) {
      SharedScrubFuncI16 = buildSharedScrubFunction(&M, true);
      fortifyCseHelper(M, *SharedScrubFuncI16, RNG);
    }
  }

  for (CSPEntry *Entry : ConstantStringPool) {
    if (!Entry->IsUTF16) {
      getRandomBytes(Entry->EncKey, 16, 32);
      uint8_t LastPlainChar = 0;
      for (unsigned i = 0; i < Entry->Data.size(); ++i) {
        const uint32_t KeyIndex = i % Entry->EncKey.size();
        const uint8_t CurrentKey =
            mixKey8(Entry->EncKey[KeyIndex], KeyIndex, i, Entry);
        const uint8_t CurrentPlainChar = Entry->Data[i];
        uint8_t val = CurrentPlainChar;
        val ^= CurrentKey;
        if ((KeyIndex * CurrentKey) % 2 == 0) {
          val = ~val;
          val ^= CurrentKey;
          val = val - LastPlainChar;
        } else {
          val = -val;
          val ^= CurrentKey;
          val = val + LastPlainChar;
        }
        Entry->Data[i] = val;
        LastPlainChar = CurrentPlainChar;
      }
    } else {
      // 16-bit oriented keys for UTF-16
      getRandomBytes(Entry->EncKey16, 8, 16); // key length in 16-bit words
      uint16_t LastPlainChar = 0;
      for (unsigned i = 0; i < Entry->Data16.size(); ++i) {
        const uint32_t KeyIndex = i % Entry->EncKey16.size();
        const uint16_t CurrentKey =
            mixKey16(Entry->EncKey16[KeyIndex], KeyIndex, i, Entry);
        const uint16_t CurrentPlainChar = Entry->Data16[i];
        uint16_t val = CurrentPlainChar;
        val ^= CurrentKey;
        if (((KeyIndex * CurrentKey) % 2) == 0) {
          val = ~val;
          val ^= CurrentKey;
          val = static_cast<uint16_t>(val - LastPlainChar);
        } else {
          val = static_cast<uint16_t>(-static_cast<int16_t>(val));
          val ^= CurrentKey;
          val = static_cast<uint16_t>(val + LastPlainChar);
        }
        Entry->Data16[i] = val;
        LastPlainChar = CurrentPlainChar;
      }
    }
  }

  // build initialization function for supported constant string users
  for (GlobalVariable *GV : ConstantStringUsers) {
    if (isValidToEncrypt(GV)) {
      Type *EltType = GV->getValueType();
      Constant *ZeroInit = Constant::getNullValue(EltType);
      GlobalVariable *DecGV =
          new GlobalVariable(M, EltType, false, GlobalValue::PrivateLinkage,
                             ZeroInit, "dec_" + GV->getName());
      DecGV->setAlignment(GV->getAlign());
      CSUser *User = new CSUser(EltType, GV, DecGV);
      User->PendingStatus = getRandomStatusValue();
      do {
        User->DoneStatus = getRandomStatusValue();
      } while (User->DoneStatus == User->PendingStatus);
      GlobalVariable *DecStatus = new GlobalVariable(
          M, Type::getInt32Ty(Ctx), false, GlobalValue::PrivateLinkage,
          ConstantInt::get(Type::getInt32Ty(Ctx), User->PendingStatus),
          "dec_status_" + GV->getName());
      User->DecStatus = DecStatus;
      User->InitFunc = buildInitFunction(&M, User);
      CSUserMap[GV] = User;
    }
  }

  // emit the constant string pool. In Fortress mode the pool may be split
  // across multiple globals (stringShardedPool) and wrapped by a page-table
  // indirection (stringPageTableAccess); decoy pools (stringFakePools) are
  // emitted alongside and pinned via llvm.compiler.used.
  emitShardedPools(M);

  // decrypt string back at every use, change the plain string use to the
  // decrypted one
  bool Changed = false;
  for (Function &F : M) {
    if (F.isDeclaration() || isTaokariGeneratedHelper(F, false))
      continue;
    Changed |= processConstantStringUse(&F);
  }

  for (auto &I : CSUserMap) {
    CSUser *User = I.second;
    Changed |= processConstantStringUse(User->InitFunc);
  }

  // L3: pin pools + page tables so the linker does not GC them. The
  // MetadataHygiene pass also recognises these via the noobf metadata set at
  // creation.
  if (!EncryptedStringTables.empty()) {
    SmallVector<GlobalValue *, 8> Used;
    for (GlobalVariable *GV : EncryptedStringTables)
      Used.push_back(GV);
    for (GlobalVariable *GV : PoolPageTable)
      Used.push_back(GV);
    if (!Used.empty())
      appendToCompilerUsed(M, Used);
  }

  // Anchors that survive deletion (extern tables, tables still loaded
  // directly) would otherwise ship the plaintext strings they point at.
  Changed |= rewriteAnchoredGlobals(M, ConstantStringUsers);
  emitAnchorInitCtor(M);

  // delete unused global variables
  deleteUnusedGlobalVariable();
  return Changed;
}

void StringEncryption::emitShardedPools(Module &M) {
  // Each pool is a separate global when sharding is enabled; otherwise
  // everything lands in one global. Per-entry head/tail junk breaks the old
  // repeated |junk|key|cipher| cadence without changing the decryptor ABI.
  const unsigned PoolCount = UseShardedPool ? 4u : 1u;
  std::vector<std::vector<uint8_t>> PoolBytes(PoolCount);
  std::vector<uint8_t> JunkBytes;
  JunkBytes.reserve(32);

  for (CSPEntry *Entry : ConstantStringPool) {
    Entry->PoolIndex = UseShardedPool ? (Entry->ID % PoolCount) : 0;
    auto &Data = PoolBytes[Entry->PoolIndex];

    JunkBytes.clear();
    getRandomBytes(JunkBytes, 16, 32);
    Data.insert(Data.end(), JunkBytes.begin(), JunkBytes.end());

    // For UTF-16: ensure 2-byte alignment to avoid misaligned i16 loads
    if (Entry->IsUTF16 && (Data.size() % 2) != 0) {
      Data.push_back(0);
    }

    Entry->Offset = static_cast<unsigned>(Data.size());
    if (!Entry->IsUTF16) {
      Data.insert(Data.end(), Entry->EncKey.begin(), Entry->EncKey.end());
    } else {
      // for UTF-16: write keys as little-endian uint16_t bytes
      for (uint16_t w : Entry->EncKey16) {
        Data.push_back(static_cast<uint8_t>(w & 0xff));
        Data.push_back(static_cast<uint8_t>((w >> 8) & 0xff));
      }
    }

    Entry->EncGapBytes = 1u + static_cast<unsigned>(RNG() % 16u);
    if (Entry->IsUTF16 && (Entry->EncGapBytes % 2u) != 0)
      ++Entry->EncGapBytes;
    JunkBytes.clear();
    getRandomBytes(JunkBytes, Entry->EncGapBytes, Entry->EncGapBytes);
    Data.insert(Data.end(), JunkBytes.begin(), JunkBytes.end());

    if (!Entry->IsUTF16) {
      Data.insert(Data.end(), Entry->Data.begin(), Entry->Data.end());
    } else {
      // append Data16 as little-endian bytes
      for (uint16_t w : Entry->Data16) {
        Data.push_back(static_cast<uint8_t>(w & 0xff));
        Data.push_back(static_cast<uint8_t>((w >> 8) & 0xff));
      }
    }

    JunkBytes.clear();
    getRandomBytes(JunkBytes, 1, 16);
    Data.insert(Data.end(), JunkBytes.begin(), JunkBytes.end());
  }

  LLVMContext &Ctx = M.getContext();
  for (unsigned P = 0; P < PoolCount; ++P) {
    Constant *CDA = ConstantDataArray::get(
        Ctx, ArrayRef<uint8_t>(PoolBytes[P].empty() ? std::vector<uint8_t>{0}
                                                    : PoolBytes[P]));
    Twine Name =
        PoolCount > 1 ? ("EncryptedStringTable_" + Twine(P))
                      : Twine("EncryptedStringTable");
    auto *GV = new GlobalVariable(M, CDA->getType(), false,
                                  GlobalValue::PrivateLinkage, CDA, Name);
    GV->addMetadata("noobf", *MDNode::get(Ctx, {}));
    EncryptedStringTables.push_back(GV);
  }
  EncryptedStringTable = EncryptedStringTables.front();

  // L3: page-table indirection over pool globals. Treat each pool global as
  // an "object" and reuse the same page-table machinery as IndirectGV. The
  // pool base address at every use site is then reconstructed via
  // buildPageTableDecryptIR, so the encrypted pools are never referenced by a
  // plain @EncryptedStringTable symbol in the function body.
  if (UsePageTableAccess) {
    std::vector<Constant *> Pools;
    for (GlobalVariable *GV : EncryptedStringTables)
      Pools.push_back(GV);
    for (Constant *C : Pools)
      PoolPageKeys[C] = RNG();
    PoolPtrEncKey = RNG();
    CreatePageTableArgs Args{};
    Args.CountLoop = chooseModulePageTableDepth(RNG);
    Args.GVNamePrefix = M.getName().str() + "_StringPools";
    Args.RNG = &RNG;
    Args.M = &M;
    Args.Objects = &Pools;
    Args.IndexMap = &PoolPageIndex;
    Args.ObjectKeys = &PoolPageKeys;
    Args.OutPageTable = &PoolPageTable;
    Args.PtrEncKey = PoolPtrEncKey;
    createPageTable(Args);
  }

  // L3: decoy pools. These never decrypt to anything meaningful; they exist
  // so an analyst hunting for string storage finds multiple candidates and
  // cannot trivially identify the real pool by symbol count or section.
  if (UseFakePools) {
    const unsigned FakeCount =
        std::max<unsigned>(2u, static_cast<unsigned>(EncryptedStringTables.size()));
    for (unsigned I = 0; I < FakeCount; ++I) {
      std::vector<uint8_t> Junk;
      getRandomBytes(Junk, 256, 1024);
      emitFakePool(M, Junk, "FakeStringPool_" + Twine(I));
    }
  }
}

GlobalVariable *StringEncryption::emitFakePool(Module &M,
                                               ArrayRef<uint8_t> Bytes,
                                               const Twine &Name) {
  LLVMContext &Ctx = M.getContext();
  Constant *CDA = ConstantDataArray::get(Ctx, Bytes);
  auto *GV = new GlobalVariable(M, CDA->getType(), false,
                                GlobalValue::PrivateLinkage, CDA, Name);
  GV->addMetadata("noobf", *MDNode::get(Ctx, {}));
  appendToCompilerUsed(M, {GV});
  return GV;
}

Value *StringEncryption::resolvePoolBase(IRBuilder<> &IRBInsert,
                                         unsigned PoolIndex, bool UnsafeNLJ) {
  GlobalVariable *GV = EncryptedStringTables[PoolIndex];
  if (!UsePageTableAccess || UnsafeNLJ) {
    auto *GEP = IRBInsert.CreateInBoundsGEP(
        GV->getValueType(), GV, {IRBInsert.getInt32(0), IRBInsert.getInt32(0)});
    return GEP;
  }
  // Build the decrypt IR at the current insert point. We need a real
  // Instruction as the insertion anchor; if the builder points at an
  // instruction use that, otherwise use the entry-block terminator.
  Instruction *InsertPt;
  BasicBlock::iterator PtIt = IRBInsert.GetInsertPoint();
  if (PtIt != IRBInsert.GetInsertBlock()->end())
    InsertPt = &*PtIt;
  else
    InsertPt = IRBInsert.GetInsertBlock()->getTerminator();
  // page-table decryption needs a Function context; derive it from
  // the insertion block.
  Function *Fn = InsertPt->getFunction();
  BuildDecryptArgs BDA{};
  BDA.FuncLoopCount = 0;
  BDA.NextIndex = PoolPageIndex[GV];
  BDA.NextIndexValue = nullptr;
  BDA.Fn = Fn;
  BDA.InsertBefore = InsertPt;
  BDA.LoadTy = PointerType::getUnqual(Fn->getContext());
  BDA.ModulePageTable = &PoolPageTable;
  BDA.FuncPageTable = &PoolPageTable; // empty when level 0
  BDA.ModuleKey = PoolPageKeys[GV];
  BDA.FuncKey = 0;
  BDA.PtrEncKey = PoolPtrEncKey;
  BDA.RuntimeSeed = 0;
  BDA.UseMBA = false;
  BDA.IntegrityCheck = false;
  BDA.PtrAuthKey = -1;
  BDA.PtrAuthDisc = 0;
  Value *Base = buildPageTableDecryptIR(BDA);
  markNoObf(Base);
  IRBInsert.SetInsertPoint(InsertPt->getParent(), InsertPt->getIterator());
  return Base;
}

// Length up to the first NUL so NUL-padded arrays compare against
// minStringLength / skipStrings like their effective string content.
static unsigned getPlainLength(ArrayRef<uint8_t> Data) {
  for (unsigned I = 0, E = Data.size(); I < E; ++I) {
    if (Data[I] == 0)
      return I;
  }
  return Data.size();
}

static unsigned getPlainLength(ArrayRef<uint16_t> Data) {
  return !Data.empty() && Data.back() == 0 ? Data.size() - 1 : Data.size();
}

uint32_t StringEncryption::getRandomStatusValue() {
  uint32_t Value = 0;
  do {
    Value = static_cast<uint32_t>(RNG() & std::numeric_limits<uint32_t>::max());
  } while (Value <= 1);
  return Value;
}

uint8_t StringEncryption::mixKey8(uint8_t Key, uint32_t KeyIndex,
                                  uint32_t Position,
                                  const CSPEntry *Entry) const {
  uint32_t Mixed = Key;
  Mixed ^= (BuildNonce >> ((Position & 3) * 8)) & 0xffu;
  Mixed ^= ((Entry->ID + 1u) * deriveStringMix(BuildNonce, 0, 0xffu)) & 0xffu;
  Mixed ^= ((Position + 1u) * deriveStringMix(BuildNonce, 8, 0xffu) +
            KeyIndex * deriveStringMix(BuildNonce, 16, 0xffu)) & 0xffu;
  return static_cast<uint8_t>(Mixed);
}

uint16_t StringEncryption::mixKey16(uint16_t Key, uint32_t KeyIndex,
                                    uint32_t Position,
                                    const CSPEntry *Entry) const {
  uint32_t Mixed = Key;
  Mixed ^= (BuildNonce >> ((Position & 1) * 16)) & 0xffffu;
  Mixed ^= ((Entry->ID + 1u) * deriveStringMix(BuildNonce, 0, 0xffffu)) &
           0xffffu;
  Mixed ^= ((Position + 1u) * deriveStringMix(BuildNonce, 16, 0xffffu) +
            KeyIndex * deriveStringMix(BuildNonce, 8, 0xffffu)) & 0xffffu;
  return static_cast<uint16_t>(Mixed);
}

bool StringEncryption::shouldSkipString(ArrayRef<uint8_t> Data) const {
  const unsigned Len = getPlainLength(Data);
  const auto Opt = ArgsOptions->cseOpt();
  if (Opt->minStringLength() && Len < Opt->minStringLength()) {
    return true;
  }
  StringRef Plain(reinterpret_cast<const char *>(Data.data()), Len);
  return std::any_of(Opt->skipStrings().begin(), Opt->skipStrings().end(),
                     [&](const std::string &Skip) { return Plain == Skip; });
}

bool StringEncryption::shouldSkipString(ArrayRef<uint16_t> Data) const {
  const unsigned Len = getPlainLength(Data);
  const auto Opt = ArgsOptions->cseOpt();
  if (Opt->minStringLength() && Len < Opt->minStringLength()) {
    return true;
  }

  std::string Plain;
  Plain.reserve(Len);
  for (unsigned I = 0; I < Len; ++I) {
    if (Data[I] > 0x7f) {
      return false;
    }
    Plain.push_back(static_cast<char>(Data[I]));
  }
  return std::any_of(Opt->skipStrings().begin(), Opt->skipStrings().end(),
                     [&](const std::string &Skip) { return Plain == Skip; });
}

template <typename T>
void StringEncryption::getRandomBytes(std::vector<T> &Bytes, uint32_t MinSize,
                                      uint32_t MaxSize) {
  uint32_t N = static_cast<uint32_t>(RNG());
  uint32_t Len;

  assert(MaxSize >= MinSize);

  if (MinSize == MaxSize) {
    Len = MinSize;
  } else {
    Len = MinSize + (N % (MaxSize - MinSize));
  }

  char *Buffer = new char[Len * sizeof(T)];
  if (auto errorCode = llvm::getRandomBytes(Buffer, Len * sizeof(T))) {
    llvm::report_fatal_error(
        StringRef("Failed to get random bytes for page table generation") +
        errorCode.message());
  }
  for (uint32_t i = 0; i < Len; ++i) {
    if constexpr (std::is_same_v<T, uint8_t>) {
      Bytes.push_back(static_cast<uint8_t>(Buffer[i]));
    } else {
      uint8_t b0 = static_cast<uint8_t>(Buffer[i * 2]);
      uint8_t b1 = static_cast<uint8_t>(Buffer[i * 2 + 1]);
      // little-endian combine
      uint16_t w = static_cast<uint16_t>(b0 | (b1 << 8));
      Bytes.push_back(w);
    }
  }

  delete[] Buffer;
}

// The decrypt function reverse of the encrypt loop above. Variant and MBA
// flags only change the *shape* of the IR, not the math, so every variant
// decrypts the same ciphertext to the same plaintext.
//
// Shared signature:
//   void @goron_decrypt_string_iN(
//       ptr plain_string, ptr data, i32 key_elem_size, i32 data_size,
//       i32 enc_gap_bytes, ptr dec_status, i32 done_status,
//       i32 string_id, i32 build_nonce)
Function *StringEncryption::buildSharedDecryptFunction(
    Module *M, bool IsUTF16, unsigned Variant, bool UseDecryptorMBA,
    bool UseFlattening, uint32_t BuildNonce) {
  LLVMContext &Ctx = M->getContext();
  IRBuilder<> IRB(Ctx);

  Type *PlainEltTy = IsUTF16 ? Type::getInt16Ty(Ctx) : Type::getInt8Ty(Ctx);
  PointerType *PtrTy = PointerType::getUnqual(Ctx);
  Type *I32Ty = Type::getInt32Ty(Ctx);

  FunctionType *FuncTy = FunctionType::get(
      Type::getVoidTy(Ctx),
      {PtrTy, PtrTy, I32Ty, I32Ty, I32Ty, PtrTy, I32Ty, I32Ty, I32Ty}, false);
  // The base name is kept stable across variants so the L1 verifier (and any
  // external symbol matchers) still find the decryptor; the variant only
  // changes the IR shape, not the symbol name.
  Twine FName = IsUTF16 ? "goron_decrypt_string_i16" : "goron_decrypt_string_i8";
  Function *DecFunc =
      Function::Create(FuncTy, GlobalValue::PrivateLinkage, FName, M);
  DecFunc->addMetadata("noobf", *MDNode::get(Ctx, {}));
  DecFunc->addFnAttr(Attribute::NoInline);
  DecFunc->addFnAttr(Attribute::OptimizeForSize);

  auto ArgIt = DecFunc->arg_begin();
  Argument *PlainString = ArgIt++;
  Argument *Data = ArgIt++;
  Argument *KeyElemSizeArg = ArgIt++;
  Argument *DataSizeArg = ArgIt++;
  Argument *EncGapBytesArg = ArgIt++;
  Argument *DecStatusArg = ArgIt++;
  Argument *DoneStatusArg = ArgIt++;
  Argument *StringIDArg = ArgIt++;
  Argument *BuildNonceArg = ArgIt;

  AttrBuilder NoCaptureAttrBuilder{Ctx};
  NoCaptureAttrBuilder.addCapturesAttr(
      llvm::CaptureInfo(llvm::CaptureComponents::None));

  PlainString->setName("plain_string");
  PlainString->addAttrs(NoCaptureAttrBuilder);
  Data->setName("data");
  Data->addAttrs(NoCaptureAttrBuilder);
  KeyElemSizeArg->setName("key_elem_size");
  DataSizeArg->setName("data_size");
  EncGapBytesArg->setName("enc_gap_bytes");
  DecStatusArg->setName("dec_status");
  DecStatusArg->addAttrs(NoCaptureAttrBuilder);
  DoneStatusArg->setName("done_status");
  StringIDArg->setName("string_id");
  BuildNonceArg->setName("build_nonce");

  BasicBlock *Enter = BasicBlock::Create(Ctx, "Enter", DecFunc);
  BasicBlock *LoopBody = BasicBlock::Create(Ctx, "LoopBody", DecFunc);
  BasicBlock *LoopBr0 = BasicBlock::Create(Ctx, "LoopBr0", DecFunc);
  BasicBlock *LoopBr1 = BasicBlock::Create(Ctx, "LoopBr1", DecFunc);
  BasicBlock *LoopEnd = BasicBlock::Create(Ctx, "LoopEnd", DecFunc);
  BasicBlock *UpdateDecStatus =
      BasicBlock::Create(Ctx, "UpdateDecStatus", DecFunc);
  BasicBlock *Exit = BasicBlock::Create(Ctx, "Exit", DecFunc);

  IRB.SetInsertPoint(Enter);
  // Compute key size in bytes: for i8 it equals key_elem_size, for i16 it's
  // key_elem_size * 2
  Value *KeySizeBytesVal = IsUTF16 ? IRB.CreateShl(KeyElemSizeArg, 1)
                                   : static_cast<Value *>(KeyElemSizeArg);
  Value *EncOffset = IRB.CreateAdd(KeySizeBytesVal, EncGapBytesArg);

  Value *EncPtr = IRB.CreateInBoundsGEP(IRB.getInt8Ty(), Data, EncOffset);
  Value *DecStatus = IRB.CreateLoad(I32Ty, DecStatusArg);
  // Variant 0: plain status load. Variant 1: volatile status load (extra
  // memory dependency an analyst must follow). Both compare against
  // done_status.
  if (Variant == 1) {
    IRB.CreateLoad(I32Ty, DecStatusArg, true);
  }
  Value *IsDecrypted = IRB.CreateICmpEQ(DecStatus, DoneStatusArg);
  IRB.CreateCondBr(IsDecrypted, Exit, LoopBody);

  IRB.SetInsertPoint(LoopBody);
  PHINode *LoopCounter = IRB.CreatePHI(IRB.getInt32Ty(), 2);
  LoopCounter->addIncoming(IRB.getInt32(0), Enter);

  PHINode *LastDecrypted = IRB.CreatePHI(PlainEltTy, 2);
  LastDecrypted->addIncoming(Constant::getNullValue(PlainEltTy), Enter);

  // Advance through the same key schedule without a divide per character.
  PHINode *KeyIdx = IRB.CreatePHI(I32Ty, 2, "strenc.key.index");
  KeyIdx->addIncoming(IRB.getInt32(0), Enter);

  Value *KeyChar = nullptr;
  if (!IsUTF16) {
    Value *KeyCharPtr = IRB.CreateInBoundsGEP(IRB.getInt8Ty(), Data, KeyIdx);
    KeyChar = IRB.CreateLoad(IRB.getInt8Ty(), KeyCharPtr);
  } else {
    Value *KeyCharPtr =
        IRB.CreateInBoundsGEP(Type::getInt16Ty(Ctx), Data, KeyIdx);
    KeyChar = IRB.CreateLoad(Type::getInt16Ty(Ctx), KeyCharPtr);
  }

  Value *KeyCharZext = IRB.CreateZExt(KeyChar, IRB.getInt32Ty());
  Value *ShiftIndex =
      IRB.CreateAnd(LoopCounter, IRB.getInt32(IsUTF16 ? 1 : 3));
  Value *Shift = IRB.CreateShl(ShiftIndex, IRB.getInt32(IsUTF16 ? 4 : 3));
  Value *NoncePart = IRB.CreateLShr(BuildNonceArg, Shift);
  Value *Mask = IRB.getInt32(IsUTF16 ? 0xffff : 0xff);
  NoncePart = IRB.CreateAnd(NoncePart, Mask);

  auto BuildMix = [&](unsigned ShiftBits) -> Value * {
    Value *Part = IRB.CreateLShr(BuildNonceArg, IRB.getInt32(ShiftBits));
    Part = IRB.CreateAnd(Part, Mask);
    return IRB.CreateOr(Part, IRB.getInt32(1));
  };
  const unsigned PositionMixShift = IsUTF16 ? 16 : 8;
  const unsigned KeyIndexMixShift = IsUTF16 ? 8 : 16;
  Value *StringPart = IRB.CreateMul(IRB.CreateAdd(StringIDArg, IRB.getInt32(1)),
                                    BuildMix(0));
  StringPart = IRB.CreateAnd(StringPart, Mask);
  Value *PositionPart =
      IRB.CreateMul(IRB.CreateAdd(LoopCounter, IRB.getInt32(1)),
                    BuildMix(PositionMixShift));
  Value *KeyIndexPart = IRB.CreateMul(KeyIdx, BuildMix(KeyIndexMixShift));
  PositionPart = IRB.CreateAnd(IRB.CreateAdd(PositionPart, KeyIndexPart), Mask);
  Value *MixedKey = IRB.CreateXor(KeyCharZext, NoncePart);
  MixedKey = IRB.CreateXor(MixedKey, StringPart);
  MixedKey = IRB.CreateXor(MixedKey, PositionPart);
  KeyChar = IRB.CreateTrunc(MixedKey, PlainEltTy);

  Value *EncChar = nullptr;
  if (!IsUTF16) {
    Value *EncCharPtr =
        IRB.CreateInBoundsGEP(IRB.getInt8Ty(), EncPtr, LoopCounter);
    EncChar = IRB.CreateLoad(IRB.getInt8Ty(), EncCharPtr, true);
  } else {
    Value *IdxBytes = IRB.CreateShl(LoopCounter, 1);
    Value *EncCharBytePtr =
        IRB.CreateInBoundsGEP(IRB.getInt8Ty(), EncPtr, IdxBytes);
    EncChar = IRB.CreateLoad(Type::getInt16Ty(Ctx), EncCharBytePtr, true);
  }

  Value *KeyIdxZext = IRB.CreateZExt(KeyIdx, IRB.getInt32Ty());
  KeyCharZext = IRB.CreateZExt(KeyChar, IRB.getInt32Ty());
  Value *Mul = IRB.CreateMul(KeyIdxZext, KeyCharZext);
  Value *BrKey = IRB.CreateAnd(Mul, IRB.getInt32(1));
  // Variant 2 swaps which branch handles which math family. Math identical,
  // control flow differs.
  const bool InvertBranchShape = (Variant == 2) || (Variant == 3);
  Value *BrCond = InvertBranchShape
                      ? IRB.CreateICmpNE(BrKey, IRB.getInt32(0))
                      : IRB.CreateICmpEQ(BrKey, IRB.getInt32(0));
  IRB.CreateCondBr(BrCond, InvertBranchShape ? LoopBr1 : LoopBr0,
                   InvertBranchShape ? LoopBr0 : LoopBr1);

  IRB.SetInsertPoint(LoopBr0);
  Value *DecChar0;
  {
    if (UseDecryptorMBA) {
      // Original math: ~((enc+last) ^ key). The xor is rewritten with the MBA
      // identity a^b == (a|b)-(a&b) so the xor pattern recogniser cannot fold
      // it back. Built in a NoFolder builder for the whole block.
      IRBuilder<NoFolder> NF(LoopBr0);
      Value *Sum = NF.CreateAdd(EncChar, LastDecrypted, "strenc.dec.sum0");
      Value *Or = NF.CreateOr(Sum, KeyChar, "strenc.dec.xor0.or");
      markNoObf(Or);
      Value *And = NF.CreateAnd(Sum, KeyChar, "strenc.dec.xor0.and");
      markNoObf(And);
      Value *Xored = NF.CreateSub(Or, And, "strenc.dec.add0");
      markNoObf(Xored);
      DecChar0 = NF.CreateNot(Xored, "strenc.dec.not0");
      NF.CreateBr(LoopEnd);
      IRB.SetInsertPoint(LoopEnd);
    } else {
      Value *Tmp = IRB.CreateAdd(EncChar, LastDecrypted);
      Tmp = IRB.CreateXor(Tmp, KeyChar);
      Tmp = IRB.CreateNot(Tmp);
      DecChar0 = Tmp;
      IRB.CreateBr(LoopEnd);
    }
  }

  IRB.SetInsertPoint(LoopBr1);
  Value *DecChar1;
  {
    if (UseDecryptorMBA) {
      // Original math: -((enc-last) ^ key). xor rewritten as (a|b)-(a&b).
      IRBuilder<NoFolder> NF(LoopBr1);
      Value *Sub = NF.CreateSub(EncChar, LastDecrypted, "strenc.dec.sub1");
      Value *Or = NF.CreateOr(Sub, KeyChar, "strenc.dec.xor1.or");
      markNoObf(Or);
      Value *And = NF.CreateAnd(Sub, KeyChar, "strenc.dec.xor1.and");
      markNoObf(And);
      Value *Xored = NF.CreateSub(Or, And, "strenc.dec.add1");
      markNoObf(Xored);
      DecChar1 = NF.CreateNeg(Xored, "strenc.dec.neg1");
      NF.CreateBr(LoopEnd);
      IRB.SetInsertPoint(LoopEnd);
    } else {
      Value *Tmp = IRB.CreateSub(EncChar, LastDecrypted);
      Tmp = IRB.CreateXor(Tmp, KeyChar);
      Tmp = IRB.CreateNeg(Tmp);
      DecChar1 = Tmp;
      IRB.CreateBr(LoopEnd);
    }
  }

  IRB.SetInsertPoint(LoopEnd);
  PHINode *BrDecChar = IRB.CreatePHI(PlainEltTy, 2);
  BrDecChar->addIncoming(DecChar0, LoopBr0);
  BrDecChar->addIncoming(DecChar1, LoopBr1);
  Value *DecChar;
  if (UseDecryptorMBA) {
    // Final xor is materialised as MBA: a^k == (a^k) [already a pure xor; we
    // rewrite as a + k - 2*(a&k) to break the xor pattern recogniser].
    IRBuilder<NoFolder> NF(LoopEnd);
    Value *And = NF.CreateAnd(BrDecChar, KeyChar, "strenc.dec.xor.and");
    markNoObf(And);
    Value *Shl = NF.CreateShl(And, ConstantInt::get(PlainEltTy, 1),
                              "strenc.dec.xor.shl");
    markNoObf(Shl);
    Value *A = NF.CreateAdd(BrDecChar, KeyChar, "strenc.dec.xor.a");
    markNoObf(A);
    DecChar = NF.CreateSub(A, Shl, "strenc.dec.xor");
    markNoObf(DecChar);
    IRB.SetInsertPoint(LoopEnd);
  } else {
    DecChar = IRB.CreateXor(BrDecChar, KeyChar);
  }

  LastDecrypted->addIncoming(DecChar, LoopEnd);
  Value *DecCharPtr =
      IRB.CreateInBoundsGEP(PlainEltTy, PlainString, LoopCounter);
  IRB.CreateStore(DecChar, DecCharPtr);

  Value *NewCounter =
      IRB.CreateAdd(LoopCounter, IRB.getInt32(1), "", true, true);
  LoopCounter->addIncoming(NewCounter, LoopEnd);
  Value *NextKeyIdx = IRB.CreateAdd(KeyIdx, IRB.getInt32(1));
  KeyIdx->addIncoming(
      IRB.CreateSelect(IRB.CreateICmpEQ(NextKeyIdx, KeyElemSizeArg),
                       IRB.getInt32(0), NextKeyIdx),
      LoopEnd);

  Value *Cond = IRB.CreateICmpEQ(NewCounter, DataSizeArg);
  IRB.CreateCondBr(Cond, UpdateDecStatus, LoopBody);

  IRB.SetInsertPoint(UpdateDecStatus);
  IRB.CreateStore(DoneStatusArg, DecStatusArg);
  IRB.CreateBr(Exit);

  IRB.SetInsertPoint(Exit);
  IRB.CreateRetVoid();

  // L3: flatten the decryptor body into a dispatcher. We do this with a
  // lightweight state-machine rewrite that lowers each original block into a
  // case of a switch on a per-call state variable. This is the same idea as
  // Flattening.cpp but local to the decryptor and guaranteed safe because the
  // body is small and acyclic (loop aside).
  if (UseFlattening)
    flattenDecryptor(*DecFunc, BuildNonce);
  return DecFunc;
}

Function *StringEncryption::buildSharedScrubFunction(Module *M, bool IsUTF16) {
  LLVMContext &Ctx = M->getContext();
  IRBuilder<> IRB(Ctx);

  Type *PlainEltTy = IsUTF16 ? Type::getInt16Ty(Ctx) : Type::getInt8Ty(Ctx);
  PointerType *PtrTy = PointerType::getUnqual(Ctx);
  Type *I32Ty = Type::getInt32Ty(Ctx);
  FunctionType *FuncTy = FunctionType::get(
      Type::getVoidTy(Ctx), {PtrTy, PtrTy, I32Ty, I32Ty, I32Ty, PtrTy, I32Ty},
      false);
  Function *ScrubFunc = Function::Create(
      FuncTy, GlobalValue::PrivateLinkage,
      IsUTF16 ? "goron_scrub_string_i16" : "goron_scrub_string_i8", M);
  ScrubFunc->addFnAttr(Attribute::NoInline);
  ScrubFunc->addFnAttr(Attribute::OptimizeForSize);

  auto ArgIt = ScrubFunc->arg_begin();
  Argument *PlainString = ArgIt++;
  Argument *Data = ArgIt++;
  Argument *KeyElemSizeArg = ArgIt++;
  Argument *DataSizeArg = ArgIt++;
  Argument *EncGapBytesArg = ArgIt++;
  Argument *DecStatusArg = ArgIt++;
  Argument *PendingStatusArg = ArgIt;

  PlainString->setName("plain_string");
  Data->setName("data");
  KeyElemSizeArg->setName("key_elem_size");
  DataSizeArg->setName("data_size");
  EncGapBytesArg->setName("enc_gap_bytes");
  DecStatusArg->setName("dec_status");
  PendingStatusArg->setName("pending_status");

  BasicBlock *Enter = BasicBlock::Create(Ctx, "Enter", ScrubFunc);
  BasicBlock *LoopBody = BasicBlock::Create(Ctx, "LoopBody", ScrubFunc);
  BasicBlock *Exit = BasicBlock::Create(Ctx, "Exit", ScrubFunc);

  IRB.SetInsertPoint(Enter);
  Value *KeySizeBytesVal = IsUTF16 ? IRB.CreateShl(KeyElemSizeArg, 1)
                                   : static_cast<Value *>(KeyElemSizeArg);
  Value *EncOffset = IRB.CreateAdd(KeySizeBytesVal, EncGapBytesArg);
  Value *EncPtr = IRB.CreateInBoundsGEP(IRB.getInt8Ty(), Data, EncOffset);
  IRB.CreateBr(LoopBody);

  IRB.SetInsertPoint(LoopBody);
  PHINode *LoopCounter = IRB.CreatePHI(IRB.getInt32Ty(), 2);
  LoopCounter->addIncoming(IRB.getInt32(0), Enter);
  Value *EncChar = nullptr;
  if (!IsUTF16) {
    Value *EncCharPtr =
        IRB.CreateInBoundsGEP(IRB.getInt8Ty(), EncPtr, LoopCounter);
    EncChar = IRB.CreateLoad(IRB.getInt8Ty(), EncCharPtr, true);
  } else {
    Value *IdxBytes = IRB.CreateShl(LoopCounter, 1);
    Value *EncCharBytePtr =
        IRB.CreateInBoundsGEP(IRB.getInt8Ty(), EncPtr, IdxBytes);
    EncChar = IRB.CreateLoad(Type::getInt16Ty(Ctx), EncCharBytePtr, true);
  }
  Value *OutPtr =
      IRB.CreateInBoundsGEP(PlainEltTy, PlainString, LoopCounter);
  IRB.CreateStore(EncChar, OutPtr);
  Value *NewCounter =
      IRB.CreateAdd(LoopCounter, IRB.getInt32(1), "", true, true);
  LoopCounter->addIncoming(NewCounter, LoopBody);
  Value *Cond = IRB.CreateICmpEQ(NewCounter, DataSizeArg);
  IRB.CreateCondBr(Cond, Exit, LoopBody);

  IRB.SetInsertPoint(Exit);
  IRB.CreateStore(PendingStatusArg, DecStatusArg);
  IRB.CreateRetVoid();
  return ScrubFunc;
}

Function *
StringEncryption::buildInitFunction(Module *M,
                                    const StringEncryption::CSUser *User) {
  LLVMContext &Ctx = M->getContext();
  IRBuilder<> IRB(Ctx);
  FunctionType *FuncTy =
      FunctionType::get(Type::getVoidTy(Ctx), {User->DecGV->getType()}, false);
  Function *InitFunc = Function::Create(
      FuncTy, GlobalValue::PrivateLinkage,
      "__global_variable_initializer_" + User->GV->getName(), M);

  auto ArgIt = InitFunc->arg_begin();
  Argument *thiz = ArgIt;

  AttrBuilder NoCaptureAttrBuilder{Ctx};
  NoCaptureAttrBuilder.addCapturesAttr(
      llvm::CaptureInfo(llvm::CaptureComponents::None));
  thiz->setName("this");
  thiz->addAttrs(NoCaptureAttrBuilder);

  // convert constant initializer into a series of instructions
  BasicBlock *Enter = BasicBlock::Create(Ctx, "Enter", InitFunc);
  BasicBlock *InitBlock = BasicBlock::Create(Ctx, "InitBlock", InitFunc);
  BasicBlock *Exit = BasicBlock::Create(Ctx, "Exit", InitFunc);

  IRB.SetInsertPoint(Enter);
  Value *DecStatus =
      IRB.CreateLoad(User->DecStatus->getValueType(), User->DecStatus);
  Value *IsDecrypted =
      IRB.CreateICmpEQ(DecStatus, IRB.getInt32(User->DoneStatus));
  IRB.CreateCondBr(IsDecrypted, Exit, InitBlock);

  IRB.SetInsertPoint(InitBlock);
  Constant *Init = User->GV->getInitializer();
  lowerGlobalConstant(Init, IRB, User->DecGV, User->Ty);
  IRB.CreateStore(IRB.getInt32(User->DoneStatus), User->DecStatus);
  IRB.CreateBr(Exit);

  IRB.SetInsertPoint(Exit);
  IRB.CreateRetVoid();
  return InitFunc;
}

void StringEncryption::lowerGlobalConstant(Constant *CV, IRBuilder<> &IRB,
                                           Value *Ptr, Type *Ty) {
  if (isa<ConstantAggregateZero>(CV)) {
    IRB.CreateStore(CV, Ptr);
    return;
  }

  if (ConstantArray *CA = dyn_cast<ConstantArray>(CV)) {
    lowerGlobalConstantArray(CA, IRB, Ptr, Ty);
  } else if (ConstantStruct *CS = dyn_cast<ConstantStruct>(CV)) {
    lowerGlobalConstantStruct(CS, IRB, Ptr, Ty);
  } else {
    IRB.CreateStore(CV, Ptr);
  }
}

void StringEncryption::lowerGlobalConstantArray(ConstantArray *CA,
                                                IRBuilder<> &IRB, Value *Ptr,
                                                Type *Ty) {
  for (unsigned i = 0, e = CA->getNumOperands(); i != e; ++i) {
    Constant *CV = CA->getOperand(i);
    Value *GEP = IRB.CreateGEP(Ty, Ptr, {IRB.getInt32(0), IRB.getInt32(i)});
    lowerGlobalConstant(CV, IRB, GEP, CV->getType());
  }
}

void StringEncryption::lowerGlobalConstantStruct(ConstantStruct *CS,
                                                 IRBuilder<> &IRB, Value *Ptr,
                                                 Type *Ty) {
  for (unsigned i = 0, e = CS->getNumOperands(); i != e; ++i) {
    Constant *CV = CS->getOperand(i);
    Value *GEP = IRB.CreateGEP(Ty, Ptr, {IRB.getInt32(0), IRB.getInt32(i)});
    lowerGlobalConstant(CV, IRB, GEP, CV->getType());
  }
}

bool StringEncryption::processConstantStringUse(Function *F) {
  auto opt = ArgsOptions->toObfuscate(ArgsOptions->cseOpt(), F);
  if (!opt.isEnabled()) {
    return false;
  }
  LowerConstantExpr(*F);
  SmallPtrSet<GlobalVariable *, 16> DecryptedGV;
  // if GV has multiple use in a block, decrypt only at the first use
  bool Changed = false;
  Module *M = F->getParent();
  LLVMContext &Ctx = M->getContext();
  Type *I32Ty = Type::getInt32Ty(Ctx);
  Type *I64Ty = Type::getInt64Ty(Ctx);
  PointerType *PtrTy = PointerType::getUnqual(Ctx);
  const bool UnsafeNLJ = functionParticipatesInNonLocalJump(*F);
  std::optional<DenseMap<BasicBlock *, ColorVector>> EHColors;
  if (F->hasPersonalityFn() && isScopedEHPersonality(
          classifyEHPersonality(F->getPersonalityFn())))
    EHColors.emplace(colorEHFunclets(*F));
  const auto *EHColorMap = EHColors ? &*EHColors : nullptr;
  // A musttail callee runs after this frame is gone. Local plaintext buffers
  // cannot be passed to it, and cleanup cannot be inserted between its call
  // and return. Keep encrypted-at-rest globals for these functions instead.
  const bool HasMustTail = llvm::any_of(instructions(F), [](Instruction &I) {
    auto *CI = dyn_cast<CallInst>(&I);
    return CI && CI->isMustTailCall();
  });
  const bool UnsafeLocalLifetime = UnsafeNLJ || HasMustTail;
  const bool UseHeap = opt.stringHeapDecrypt() && !UnsafeLocalLifetime;
  const bool UseStack =
      !UnsafeLocalLifetime &&
      ((opt.stringLocalStackDecrypt() && !UseHeap) || UseDelayedDecrypt);
  const bool ReencryptAfterUse =
      !UnsafeLocalLifetime &&
      (opt.stringReencryptAfterUse() || UseDelayedDecrypt);
  FunctionCallee MallocFn;
  FunctionCallee FreeFn;
  SmallVector<Value *, 16> HeapAllocs;
  if (UseHeap) {
    MallocFn = M->getOrInsertFunction(
        "malloc", FunctionType::get(PtrTy, {I64Ty}, false));
    FreeFn = M->getOrInsertFunction("free",
                                    FunctionType::get(Type::getVoidTy(Ctx),
                                                      {PtrTy}, false));
  }

  auto emitDecrypt = [&](IRBuilder<> &IRB, CSPEntry *Entry, Value *&Data,
                         bool Temporary) -> Value * {
    // L3: pool base may be resolved through a page table; otherwise use the
    // direct global GEP. The per-entry offset indexes into the chosen shard.
    Value *PoolBase = resolvePoolBase(IRB, Entry->PoolIndex, UnsafeNLJ);
    Data = IRB.CreateInBoundsGEP(
        IRB.getInt8Ty(), PoolBase, IRB.getInt32(Entry->Offset));
    Function *DecFunc = Entry->IsUTF16 ? SharedDecFuncI16 : SharedDecFuncI8;
    uint32_t KeyElemSize = Entry->IsUTF16
                               ? static_cast<uint32_t>(Entry->EncKey16.size())
                               : static_cast<uint32_t>(Entry->EncKey.size());
    uint32_t DataSize = Entry->IsUTF16
                            ? static_cast<uint32_t>(Entry->Data16.size())
                            : static_cast<uint32_t>(Entry->Data.size());
    Value *OutBuf = Entry->DecGV;
    Value *StatusPtr = Entry->DecStatus;
    if (Temporary) {
      // The use may be inside a loop. Allocate once per invocation, then
      // reset at the use site; a non-entry alloca grows the stack each trip.
      IRBuilder<> EntryIRB(&*F->getEntryBlock().getFirstInsertionPt());
      StatusPtr = EntryIRB.CreateAlloca(I32Ty, nullptr, "strenc.status");
      IRB.CreateStore(IRB.getInt32(Entry->PendingStatus), StatusPtr);
      if (UseHeap) {
        uint64_t Bytes = DataSize * (Entry->IsUTF16 ? 2ull : 1ull);
        Align BufferAlign = Entry->SrcGV->getAlign().valueOrOne();
        if (auto DecAlign = Entry->DecGV->getAlign())
          BufferAlign = std::max(BufferAlign, *DecAlign);
        IRBuilder<> EntryIRB(&*F->getEntryBlock().getFirstInsertionPt());
        // malloc need not satisfy an explicitly over-aligned source global.
        // Reserve room to align the plaintext view, but free the raw pointer.
        Value *Raw = EntryIRB.CreateCall(
            MallocFn, {EntryIRB.getInt64(Bytes + BufferAlign.value() - 1)});
        HeapAllocs.push_back(Raw);
        OutBuf = Raw;
        if (BufferAlign > Align(1)) {
          Value *Address = EntryIRB.CreatePtrToInt(Raw, I64Ty);
          Address = EntryIRB.CreateAdd(
              Address, EntryIRB.getInt64(BufferAlign.value() - 1));
          Address = EntryIRB.CreateAnd(
              Address, EntryIRB.getInt64(~(BufferAlign.value() - 1)));
          OutBuf = EntryIRB.CreateIntToPtr(Address, PtrTy);
        }
      } else {
        IRBuilder<> EntryIRB(&*F->getEntryBlock().getFirstInsertionPt());
        AllocaInst *Tmp =
            EntryIRB.CreateAlloca(Entry->DecGV->getValueType());
        Align A = Entry->SrcGV->getAlign().valueOrOne();
        if (auto Dec = Entry->DecGV->getAlign())
          A = std::max(A, *Dec);
        Tmp->setAlignment(A);
        OutBuf = Tmp;
      }
    }
    Value *Callee = resolveDecryptorCallee(IRB, DecFunc, UnsafeNLJ);
    fixEH(createDecryptorCall(IRB, Callee, DecFunc,
                              {OutBuf, Data, IRB.getInt32(KeyElemSize),
                               IRB.getInt32(DataSize),
                               IRB.getInt32(Entry->EncGapBytes), StatusPtr,
                               IRB.getInt32(Entry->DoneStatus),
                               IRB.getInt32(Entry->ID),
                               IRB.getInt32(BuildNonce)}),
          EHColorMap);
    return OutBuf;
  };

  struct DeferredScrub {
    CSPEntry *Entry;
    Value *OutBuf;
    AllocaInst *LiveFlag;
  };
  SmallVector<DeferredScrub, 8> DeferredScrubs;

  auto emitScrubCall = [&](IRBuilder<> &IRB, CSPEntry *Entry, Value *OutBuf,
                           Value *Data, bool Temporary) {
    uint32_t KeyElemSize = Entry->IsUTF16
                               ? static_cast<uint32_t>(Entry->EncKey16.size())
                               : static_cast<uint32_t>(Entry->EncKey.size());
    uint32_t DataSize = Entry->IsUTF16
                            ? static_cast<uint32_t>(Entry->Data16.size())
                            : static_cast<uint32_t>(Entry->Data.size());
    Function *ScrubFunc =
        Entry->IsUTF16 ? SharedScrubFuncI16 : SharedScrubFuncI8;
    Value *StatusPtr = Temporary ? nullptr : static_cast<Value *>(Entry->DecStatus);
    if (Temporary) {
      IRBuilder<> EntryIRB(&*F->getEntryBlock().getFirstInsertionPt());
      StatusPtr = EntryIRB.CreateAlloca(I32Ty, nullptr, "strenc.scrubstatus");
      IRB.CreateStore(IRB.getInt32(Entry->PendingStatus), StatusPtr);
    }
    fixEH(IRB.CreateCall(ScrubFunc,
                         {OutBuf, Data, IRB.getInt32(KeyElemSize),
                          IRB.getInt32(DataSize),
                          IRB.getInt32(Entry->EncGapBytes), StatusPtr,
                          IRB.getInt32(Entry->PendingStatus)}),
          EHColorMap);
  };

  auto emitAfterUse = [&](Instruction &Inst, CSPEntry *Entry, Value *OutBuf,
                          Value *Data, bool Temporary) {
    if (Temporary && UseDelayedDecrypt &&
        !canScrubImmediatelyAfter(Inst, OutBuf)) {
      // The buffer holds plaintext only on paths through this use site, so
      // the per-return flush tests an entry-block live flag: zero-initialized
      // before any use, set here once the decrypt ran. The flag load and the
      // scrub's OutBuf (entry-placed alloca) dominate every return
      // unconditionally and the flush recomputes the pool GEP at the scrub
      // site, so no dominance reasoning is needed; paths that skipped the
      // site read zero and never touch the uncreated buffer.
      IRBuilder<> EntryIRB(&*F->getEntryBlock().getFirstInsertionPt());
      AllocaInst *LiveFlag = EntryIRB.CreateAlloca(
          EntryIRB.getInt8Ty(), nullptr, "strenc.scrublive");
      EntryIRB.CreateStore(EntryIRB.getInt8(0), LiveFlag);
      IRBuilder<> SiteIRB(&Inst);
      SiteIRB.CreateStore(SiteIRB.getInt8(1), LiveFlag);
      DeferredScrubs.push_back({Entry, OutBuf, LiveFlag});
      return;
    }
    Instruction *Next = Inst.getNextNode();
    if (!Next)
      return;
    Instruction *InsertAfter = &Inst;
    if (ReencryptAfterUse && Inst.getType()->isPointerTy()) {
      Instruction *OnlyConsumer = nullptr;
      for (User *U : Inst.users()) {
        auto *UserInst = dyn_cast<Instruction>(U);
        if (!UserInst || UserInst->getType()->isPointerTy())
          return;
        if (OnlyConsumer && OnlyConsumer != UserInst)
          return;
        OnlyConsumer = UserInst;
      }
      if (!OnlyConsumer)
        return;
      InsertAfter = OnlyConsumer;
      Next = InsertAfter->getNextNode();
      if (!Next)
        return;
    }
    IRBuilder<> IRB(Next);
    if (!Temporary && ReencryptAfterUse &&
        canScrubImmediatelyAfter(Inst, OutBuf))
      emitScrubCall(IRB, Entry, OutBuf, Data, false);
    if (Temporary && UseDelayedDecrypt)
      emitScrubCall(IRB, Entry, OutBuf, Data, true);
  };

  for (BasicBlock &BB : *F) {
    DecryptedGV.clear();
    for (Instruction &Inst : BB) {
      if (PHINode *PHI = dyn_cast<PHINode>(&Inst)) {
        SmallPtrSet<BasicBlock *, 4> Initialized;
        for (unsigned int i = 0; i < PHI->getNumIncomingValues(); ++i) {
          if (GlobalVariable *GV =
                  dyn_cast<GlobalVariable>(PHI->getIncomingValue(i))) {
            auto Iter1 = CSPEntryMap.find(GV);
            auto Iter2 = CSUserMap.find(GV);
            if (Iter1 == CSPEntryMap.end() && Iter2 == CSUserMap.end())
              continue;
            // Separate predecessors need their own initialization. Parallel
            // edges from one predecessor share the same original PHI value.
            BasicBlock *Pred = PHI->getIncomingBlock(i);
            bool FirstIncoming = Initialized.insert(Pred).second;
            if (Iter2 != CSUserMap.end()) {
              CSUser *User = Iter2->second;
              if (FirstIncoming) {
                IRBuilder<> IRB(getPHIIncomingInsertionPoint(Pred));
                fixEH(IRB.CreateCall(User->InitFunc, {User->DecGV}), EHColorMap);
              }
              PHI->setIncomingValue(i, User->DecGV);
            } else {
              CSPEntry *Entry = Iter1->second;
              if (FirstIncoming) {
                IRBuilder<> IRB(getPHIIncomingInsertionPoint(Pred));
                Value *Data = nullptr;
                emitDecrypt(IRB, Entry, Data, false);
              }
              PHI->setIncomingValue(i, Entry->DecGV);
            }
            MaybeDeadGlobalVars.insert(GV);
            Changed = true;
          }
        }
      } else {
        for (User::op_iterator op = Inst.op_begin(); op != Inst.op_end();
             ++op) {
          if (GlobalVariable *GV = dyn_cast<GlobalVariable>(*op)) {
            auto Iter1 = CSPEntryMap.find(GV);
            auto Iter2 = CSUserMap.find(GV);
            if (Iter2 != CSUserMap.end()) {
              CSUser *User = Iter2->second;
              if (DecryptedGV.count(GV) > 0) {
                Inst.replaceUsesOfWith(GV, User->DecGV);
              } else {

                Instruction *InsertPoint =
                    Inst.isEHPad()
                        ? &*F->getEntryBlock().getFirstInsertionPt()
                        : &Inst;
                IRBuilder<> IRB(InsertPoint);
                fixEH(IRB.CreateCall(User->InitFunc, {User->DecGV}),
                      EHColorMap);
                Inst.replaceUsesOfWith(GV, User->DecGV);
                MaybeDeadGlobalVars.insert(GV);
                DecryptedGV.insert(GV);
              }
              Changed = true;
            } else if (Iter1 != CSPEntryMap.end()) {
              CSPEntry *Entry = Iter1->second;
              const bool Temporary =
                  !F->hasPersonalityFn() && (UseStack || UseHeap) &&
                  useAllowsFunctionLocalTemporary(Inst, GV);
              const bool CacheGlobal = !Temporary && !ReencryptAfterUse;
              if (CacheGlobal && DecryptedGV.count(GV) > 0) {
                Inst.replaceUsesOfWith(GV, Entry->DecGV);
              } else {
                Instruction *InsertPoint =
                    Inst.isEHPad()
                        ? &*F->getEntryBlock().getFirstInsertionPt()
                        : &Inst;
                IRBuilder<> IRB(InsertPoint);

                Value *Data = nullptr;
                Value *OutBuf = emitDecrypt(IRB, Entry, Data, Temporary);

                Inst.replaceUsesOfWith(GV, OutBuf);
                emitAfterUse(Inst, Entry, OutBuf, Data, Temporary);
                MaybeDeadGlobalVars.insert(GV);
                if (CacheGlobal)
                  DecryptedGV.insert(GV);
              }
              Changed = true;
            }
          }
        }
      }
    }
  }
  if (!DeferredScrubs.empty() || UseHeap) {
    SmallVector<ReturnInst *, 8> Rets;
    for (BasicBlock &BB : *F)
      if (auto *Ret = dyn_cast<ReturnInst>(BB.getTerminator()))
        Rets.push_back(Ret);
    for (ReturnInst *Ret : Rets) {
      BasicBlock &BB = *Ret->getParent();
      if (DeferredScrubs.empty()) {
        IRBuilder<> IRB(Ret);
        for (Value *HeapAlloc : HeapAllocs)
          IRB.CreateCall(FreeFn, {HeapAlloc});
        continue;
      }
      BasicBlock *Tail =
          BasicBlock::Create(Ctx, "strenc.exit", F, BB.getNextNode());
      Ret->removeFromParent();
      Ret->insertBefore(*Tail, Tail->end());
      IRBuilder<> TailIRB(Ret);
      for (Value *HeapAlloc : HeapAllocs)
        TailIRB.CreateCall(FreeFn, {HeapAlloc});
      BasicBlock *Next = Tail;
      for (auto It = DeferredScrubs.rbegin(); It != DeferredScrubs.rend();
           ++It) {
        const DeferredScrub &S = *It;
        BasicBlock *Check = BasicBlock::Create(Ctx, "strenc.chk", F, Next);
        BasicBlock *ScrubBB = BasicBlock::Create(Ctx, "strenc.scrub", F, Next);
        IRBuilder<> ScrubIRB(ScrubBB);
        ScrubIRB.CreateBr(Next);
        ScrubIRB.SetInsertPoint(ScrubBB->getFirstInsertionPt());
        Value *Data = ScrubIRB.CreateInBoundsGEP(
            ScrubIRB.getInt8Ty(),
            resolvePoolBase(ScrubIRB, S.Entry->PoolIndex, UnsafeNLJ),
            ScrubIRB.getInt32(S.Entry->Offset));
        emitScrubCall(ScrubIRB, S.Entry, S.OutBuf, Data, true);
        IRBuilder<> CheckIRB(Check);
        Value *Live = CheckIRB.CreateLoad(CheckIRB.getInt8Ty(), S.LiveFlag);
        CheckIRB.CreateCondBr(
            CheckIRB.CreateICmpNE(Live, CheckIRB.getInt8(0)), ScrubBB, Next);
        Next = Check;
      }
      IRBuilder<>(&BB).CreateBr(Next);
    }
  }
  if (Changed)
    F->addMetadata("noobf", *MDNode::get(F->getContext(), {}));
  return Changed;
}

Value *StringEncryption::resolveDecryptorCallee(IRBuilder<> &IRBInsert,
                                                Function *DecFunc,
                                                bool UnsafeNLJ) {
  if (!UseDecryptorIndirectCall || UnsafeNLJ)
    return DecFunc;
  // indirect-call hardening is owned by the dedicated IndirectCall
  // pass downstream. Rather than duplicate its page-table machinery here
  // (which would race the global CalleeIndex map), we route the call through
  // an opaque pointer loaded from a private global. The IndirectCall pass
  // later picks this up as a normal indirect call site if it is enabled.
  Module *M = DecFunc->getParent();
  GlobalVariable *&Slot = DecryptorSlots[DecFunc];
  if (!Slot) {
    auto *PtrTy = PointerType::getUnqual(M->getContext());
    Slot = new GlobalVariable(*M, PtrTy, false, GlobalValue::PrivateLinkage,
                              ConstantExpr::getBitCast(DecFunc, PtrTy),
                              "strenc.decslot." + DecFunc->getName());
    Slot->addMetadata("noobf", *MDNode::get(M->getContext(), {}));
    // Pin the slot so the linker does not GC it and so the constant folder
    // sees a real external use it cannot collapse.
    appendToCompilerUsed(*M, {Slot});
  }
  Value *Loaded = IRBInsert.CreateAlignedLoad(
      Slot->getValueType(), Slot, Align{1}, true, "strenc.deccallee");
  markNoObf(Loaded);
  return Loaded;
}

void StringEncryption::flattenDecryptor(Function &F, uint32_t BuildNonce) {
  // Local, self-contained control-flow flattening of the decryptor body. The
  // decryptor has exactly one conditional branch (the two-way loop body
  // split). We rewrite that cond_br into a switch dispatcher with a junk
  // default case, so the CFG no longer looks like a clean if/else loop.
  //
  // Semantics are preserved because the switch covers exactly the two real
  // successors plus an unreachable trap default.
  BasicBlock *LoopBody = nullptr;
  BranchInst *LoopBodyTerm = nullptr;
  for (BasicBlock &BB : F) {
    if (BB.getName() == "LoopBody") {
      LoopBody = &BB;
      LoopBodyTerm = dyn_cast<BranchInst>(BB.getTerminator());
      break;
    }
  }
  if (!LoopBodyTerm || !LoopBodyTerm->isConditional())
    return;
  BasicBlock *Succ0 = LoopBodyTerm->getSuccessor(0);
  BasicBlock *Succ1 = LoopBodyTerm->getSuccessor(1);
  Value *BrKey = LoopBodyTerm->getCondition();

  IRBuilder<> IRB(LoopBody);
  IRB.SetInsertPoint(LoopBodyTerm);
  // ZExt the i1 condition to i32 so it can drive a switch. cond_br true
  // goes to successor 0, false to successor 1; the cases must match that.
  Value *KeyI32 = IRB.CreateZExt(BrKey, IRB.getInt32Ty(), "strenc.flat.key");
  BasicBlock *Trap = BasicBlock::Create(F.getContext(), "Trap", &F);
  IRBuilder<> TrapB(Trap);
  TrapB.CreateCall(
      Intrinsic::getOrInsertDeclaration(F.getParent(), Intrinsic::trap));
  TrapB.CreateUnreachable();
  auto *Switch = IRB.CreateSwitch(KeyI32, Trap, 2);
  Switch->addCase(IRB.getInt32(1), Succ0);
  Switch->addCase(IRB.getInt32(0), Succ1);
  // Add a couple of junk cases pointing at the trap to bulk out the table
  // without changing reachability. Mask junk values out of the real range.
  unsigned JunkSeed = (BuildNonce >> 8) ^ (BuildNonce << 7) ^ (BuildNonce | 1u);
  for (unsigned I = 0; I < 3; ++I) {
    unsigned Junk = 2u + ((JunkSeed + I * deriveStringMix(BuildNonce, 16, 0xffu)) &
                          0x7fffffu);
    if (Junk <= 1)
      continue;
    Switch->addCase(IRB.getInt32(Junk), Trap);
  }
  LoopBodyTerm->eraseFromParent();
}

// Depth-first rewrite of an anchor initializer. Only pooled string globals are
// substituted (their image); references to any other global stop the descent,
// which also keeps cyclic anchor graphs from recursing forever. The image has
// the same type as the source string, so GEP/bitcast expressions over it keep
// their indices and type.
Constant *StringEncryption::rewriteAnchorConstant(Constant *C, Module &M) {
  if (auto *GV = dyn_cast<GlobalVariable>(C)) {
    if (GV->getName().starts_with("llvm."))
      return C;
    auto Iter = CSPEntryMap.find(GV);
    if (Iter == CSPEntryMap.end())
      return C;
    CSPEntry *Entry = Iter->second;
    if (!Entry->AncGV) {
      LLVMContext &Ctx = M.getContext();
      Entry->AncGV = new GlobalVariable(
          M, GV->getValueType(), false, GlobalValue::PrivateLinkage,
          Constant::getNullValue(GV->getValueType()),
          "anc" + Twine::utohexstr(Entry->ID) + GV->getName());
      Entry->AncGV->setAlignment(GV->getAlign());
      Entry->AncGV->addMetadata("noobf", *MDNode::get(Ctx, {}));
      Entry->AncStatus = new GlobalVariable(
          M, Type::getInt32Ty(Ctx), false, GlobalValue::PrivateLinkage,
          ConstantInt::get(Type::getInt32Ty(Ctx), Entry->PendingStatus),
          "anc_status_" + Twine::utohexstr(Entry->ID) + GV->getName());
      AnchorImages.push_back(Entry);
    }
    return Entry->AncGV;
  }
  if (auto *CE = dyn_cast<ConstantExpr>(C)) {
    SmallVector<Constant *, 4> Ops;
    bool Changed = false;
    for (unsigned I = 0, E = CE->getNumOperands(); I != E; ++I) {
      Constant *New = rewriteAnchorConstant(CE->getOperand(I), M);
      Changed |= New != CE->getOperand(I);
      Ops.push_back(New);
    }
    return Changed ? CE->getWithOperands(Ops) : C;
  }
  if (auto *CA = dyn_cast<ConstantArray>(C)) {
    SmallVector<Constant *, 8> Ops;
    bool Changed = false;
    for (unsigned I = 0, E = CA->getNumOperands(); I != E; ++I) {
      Constant *New = rewriteAnchorConstant(CA->getOperand(I), M);
      Changed |= New != CA->getOperand(I);
      Ops.push_back(New);
    }
    return Changed ? ConstantArray::get(CA->getType(), Ops) : C;
  }
  if (auto *CS = dyn_cast<ConstantStruct>(C)) {
    SmallVector<Constant *, 8> Ops;
    bool Changed = false;
    for (unsigned I = 0, E = CS->getNumOperands(); I != E; ++I) {
      Constant *New = rewriteAnchorConstant(CS->getOperand(I), M);
      Changed |= New != CS->getOperand(I);
      Ops.push_back(New);
    }
    return Changed ? ConstantStruct::get(CS->getType(), Ops) : C;
  }
  if (auto *CV = dyn_cast<ConstantVector>(C)) {
    SmallVector<Constant *, 8> Ops;
    bool Changed = false;
    for (unsigned I = 0, E = CV->getNumOperands(); I != E; ++I) {
      Constant *New = rewriteAnchorConstant(CV->getOperand(I), M);
      Changed |= New != CV->getOperand(I);
      Ops.push_back(New);
    }
    return Changed ? ConstantVector::get(Ops) : C;
  }
  return C;
}

// An anchor whose function uses were all replaced gets erased together with
// its initializer (constant-string-user path covers its readers), so only
// surviving anchors need the rewrite. Rewritten local strings become deletable
// once their last anchor stops referencing them; external-linkage strings stay
// plaintext by definition (their symbol content is a cross-TU ABI).
bool StringEncryption::rewriteAnchoredGlobals(
    Module &M, SmallPtrSetImpl<GlobalVariable *> &Anchors) {
  bool Changed = false;
  for (GlobalVariable *GV : Anchors) {
    if (!GV->hasInitializer())
      continue;
    // llvm.* globals (llvm.global.annotations et al) feed compile-time pass
    // reads that run before any ctor; their initializers must stay untouched.
    if (GV->getName().starts_with("llvm."))
      continue;
    if (MaybeDeadGlobalVars.count(GV) && GV->hasLocalLinkage())
      continue;
    Constant *NewInit = rewriteAnchorConstant(GV->getInitializer(), M);
    if (NewInit == GV->getInitializer())
      continue;
    GV->setInitializer(NewInit);
    Changed = true;
  }
  for (CSPEntry *Entry : AnchorImages) {
    if (Entry->SrcGV->hasLocalLinkage())
      MaybeDeadGlobalVars.insert(Entry->SrcGV);
  }
  return Changed;
}

// Rewritten initializers hand out image addresses that readers the pass never
// touches may dereference (foreign TUs through extern tables, loads from
// mutable tables). Decrypt every image in a priority-0 module ctor so those
// reads observe plaintext from the earliest legal point. The images use their
// own status globals: lazy decryption at normal use sites stays independent.
void StringEncryption::emitAnchorInitCtor(Module &M) {
  if (AnchorImages.empty())
    return;
  LLVMContext &Ctx = M.getContext();
  IRBuilder<> IRB(Ctx);
  Function *Ctor = Function::Create(
      FunctionType::get(Type::getVoidTy(Ctx), {}, false),
      GlobalValue::PrivateLinkage, "__taokari_strenc_anchor_init", &M);
  Ctor->addMetadata("noobf", *MDNode::get(Ctx, {}));
  BasicBlock *Enter = BasicBlock::Create(Ctx, "Enter", Ctor);
  IRB.SetInsertPoint(Enter);
  IRB.CreateRetVoid();
  for (CSPEntry *Entry : AnchorImages) {
    IRB.SetInsertPoint(Ctor->getEntryBlock().getTerminator());
    Value *PoolBase = resolvePoolBase(IRB, Entry->PoolIndex, false);
    Value *Data =
        IRB.CreateInBoundsGEP(IRB.getInt8Ty(), PoolBase,
                              IRB.getInt32(Entry->Offset));
    Function *DecFunc = Entry->IsUTF16 ? SharedDecFuncI16 : SharedDecFuncI8;
    uint32_t KeyElemSize = Entry->IsUTF16
                               ? static_cast<uint32_t>(Entry->EncKey16.size())
                               : static_cast<uint32_t>(Entry->EncKey.size());
    uint32_t DataSize = Entry->IsUTF16
                            ? static_cast<uint32_t>(Entry->Data16.size())
                            : static_cast<uint32_t>(Entry->Data.size());
    Value *Callee = resolveDecryptorCallee(IRB, DecFunc, false);
    IRB.CreateCall(DecFunc->getFunctionType(), Callee,
                   {Entry->AncGV, Data, IRB.getInt32(KeyElemSize),
                    IRB.getInt32(DataSize),
                    IRB.getInt32(Entry->EncGapBytes), Entry->AncStatus,
                    IRB.getInt32(Entry->DoneStatus), IRB.getInt32(Entry->ID),
                    IRB.getInt32(BuildNonce)});
  }
  fortifyCseHelper(M, *Ctor, RNG);
  appendToGlobalCtors(M, Ctor, 0);
}

bool StringEncryption::isValidToEncrypt(GlobalVariable *GV) {
  if (GV->isConstant() && GV->hasInitializer()) {
    return GV->getInitializer() != nullptr;
  } else {
    return false;
  }
}

void StringEncryption::deleteUnusedGlobalVariable() {
  bool Changed = true;
  while (Changed) {
    Changed = false;
    for (auto Iter = MaybeDeadGlobalVars.begin();
         Iter != MaybeDeadGlobalVars.end();) {
      GlobalVariable *GV = *Iter;
      if (!GV->hasLocalLinkage()) {
        ++Iter;
        continue;
      }

      GV->removeDeadConstantUsers();
      if (GV->use_empty()) {
        if (GV->hasInitializer()) {
          Constant *Init = GV->getInitializer();
          GV->setInitializer(nullptr);
          if (isSafeToDestroyConstant(Init))
            Init->destroyConstant();
        }
        Iter = MaybeDeadGlobalVars.erase(Iter);
        GV->eraseFromParent();
        Changed = true;
      } else {
        ++Iter;
      }
    }
  }
}

ModulePass *llvm::createStringEncryptionPass(ObfuscationOptions *argsOptions) {
  return new StringEncryption(argsOptions);
}

INITIALIZE_PASS(StringEncryption, "string-encryption",
                "Enable IR String Encryption", false, false)
