// Part of rustGhidra, under the Apache License 2.0.
#include "memoryloops.hh"
#include <algorithm>

namespace ghidra {

/// \param f is the block where the loop begins
/// \param s is the block that goes back to it
/// \return \b true if there is one way in and one way back
bool MemoryLoop::setBlocks(BlockBasic *f,BlockBasic *s)

{
  first = f;
  second = s;
  if (first->sizeIn() != 2 || first->isEntryPoint()) return false;
  if (first->getIn(0) == first->getIn(1)) return false;
  if (first->getIn(0) == second)
    slotIn = 1;
  else if (first->getIn(1) == second)
    slotIn = 0;
  else
    return false;
  return (first == second || (second->sizeIn() == 1 && second->getIn(0) == first));
}

/// Constants are not put into a MULTIEQUAL. There is always a COPY.
/// \param vn is any value
/// \param val will hold the constant
/// \return \b true if it is one
bool MemoryLoop::isConstant(const Varnode *vn,uintb &val)

{
  if (vn->isWritten() && vn->getDef()->code() == CPUI_COPY)
    vn = vn->getDef()->getIn(0);
  if (!vn->isConstant()) return false;
  val = vn->getOffset();
  return true;
}

/// \param vn is the value at the end of a round
/// \param start is the value at its start
/// \param step will hold the difference
/// \return \b true if it is a constant
bool MemoryLoop::findStep(Varnode *vn,Varnode *start,uintb &step) const

{
  step = 0;
  for(int4 i=0;i<8;++i) {
    if (vn == start) return true;
    if (!isInside(vn)) return false;
    PcodeOp *op = vn->getDef();
    switch(op->code()) {
      case CPUI_COPY:
	break;
      case CPUI_INT_ADD:
	if (!op->getIn(1)->isConstant()) return false;
	step += op->getIn(1)->getOffset();
	break;
      case CPUI_INT_SUB:
	if (!op->getIn(1)->isConstant()) return false;
	step -= op->getIn(1)->getOffset();
	break;
      case CPUI_PTRADD:
	if (!op->getIn(1)->isConstant()) return false;
	step += op->getIn(1)->getOffset() * op->getIn(2)->getOffset();
	break;
      default:
	return false;
    }
    step &= calc_mask(start->getSize());
    vn = op->getIn(0);
  }
  return false;
}

/// \param vn is any value that is used in the loop
/// \param res will hold how it changes
/// \param depth is the number of operations that led here
/// \return \b true if it changes by the same constant in each round, or not at all
bool MemoryLoop::find(Varnode *vn,Value &res,int4 depth) const

{
  uintb mask = calc_mask(vn->getSize());
  res.base = (Varnode *)0;
  res.offset = 0;
  res.step = 0;
  if (isConstant(vn,res.offset)) return true;
  if (!isInside(vn)) {
    res.base = vn;
    return true;
  }
  if (depth > 8) return false;
  PcodeOp *op = vn->getDef();
  Value other;
  switch(op->code()) {
    case CPUI_MULTIEQUAL:
      if (op->getParent() != first) return false;
      if (isInside(op->getIn(slotIn)) || !find(op->getIn(slotIn),res,depth+1)) return false;
      return findStep(op->getIn(1-slotIn),vn,res.step);
    case CPUI_COPY:
      return find(op->getIn(0),res,depth+1);
    case CPUI_INT_ADD:
    case CPUI_INT_SUB:
      if (!find(op->getIn(0),res,depth+1) || !find(op->getIn(1),other,depth+1)) return false;
      if (op->code() == CPUI_INT_SUB) {
	if (other.base != (Varnode *)0) return false;
	res.offset -= other.offset;
	res.step -= other.step;
      }
      else {
	if (res.base != (Varnode *)0 && other.base != (Varnode *)0) return false;
	if (res.base == (Varnode *)0)
	  res.base = other.base;
	res.offset += other.offset;
	res.step += other.step;
      }
      break;
    case CPUI_PTRADD:
      if (!find(op->getIn(0),res,depth+1) || !find(op->getIn(1),other,depth+1)) return false;
      if (other.base != (Varnode *)0) return false;
      res.offset += other.offset * op->getIn(2)->getOffset();
      res.step += other.step * op->getIn(2)->getOffset();
      break;
    case CPUI_INT_MULT:
      if (!op->getIn(1)->isConstant() || !find(op->getIn(0),res,depth+1)) return false;
      if (res.base != (Varnode *)0) return false;
      res.offset *= op->getIn(1)->getOffset();
      res.step *= op->getIn(1)->getOffset();
      break;
    case CPUI_INT_ZEXT:
    case CPUI_INT_SEXT:
      // No string is so long that the smaller number would start over
      if (op->getIn(0)->getSize() < 4 || !find(op->getIn(0),res,depth+1)) return false;
      if (res.base != (Varnode *)0) return false;
      if (op->code() == CPUI_INT_SEXT) {
	res.offset = sign_extend(res.offset,op->getIn(0)->getSize(),vn->getSize());
	res.step = sign_extend(res.step,op->getIn(0)->getSize(),vn->getSize());
      }
      else if (signbit_negative(res.offset,op->getIn(0)->getSize()) ||
	       signbit_negative(res.step,op->getIn(0)->getSize()))
	return false;
      break;
    default:
      return false;
  }
  res.offset &= mask;
  res.step &= mask;
  return true;
}

/// \param branch is the last operation of a block with two ways out
/// \param tested will hold the value that is compared with zero
/// \param zeroOut will hold \b true if the \e true way out is the one for zero
/// \return \b true if the decision is whether something is zero
bool MemoryLoop::isZeroTest(PcodeOp *branch,Varnode *&tested,bool &zeroOut)

{
  if (branch == (PcodeOp *)0 || branch->code() != CPUI_CBRANCH) return false;
  Varnode *cond = branch->getIn(1);
  if (!cond->isWritten()) return false;
  PcodeOp *op = cond->getDef();
  if (op->code() != CPUI_INT_EQUAL && op->code() != CPUI_INT_NOTEQUAL) return false;
  if (!op->getIn(1)->isConstant() || op->getIn(1)->getOffset() != 0) return false;
  if (op->getParent() != branch->getParent() || cond->loneDescend() != branch) return false;
  tested = op->getIn(0);
  zeroOut = ((op->code() == CPUI_INT_EQUAL) != branch->isBooleanFlip());
  return true;
}

bool MemoryLoop::isUsedOutside(Varnode *vn,const MemoryLoop &loop)

{
  list<PcodeOp *>::const_iterator iter;
  for(iter=vn->beginDescend();iter!=vn->endDescend();++iter)
    if (!loop.isInside(*iter)) return true;
  return false;
}

/// \param vn is a value from the loop
/// \param newvn is what to use after the loop in its place
void MemoryLoop::replaceOutside(Varnode *vn,Varnode *newvn)

{
  vector<PcodeOp *> uses;
  list<PcodeOp *>::const_iterator iter;
  for(iter=vn->beginDescend();iter!=vn->endDescend();++iter)
    if (!isInside(*iter)) uses.push_back(*iter);
  for(int4 i=0;i<uses.size();++i) {
    int4 slot = uses[i]->getSlot(vn);
    if (slot < uses[i]->numInput())	// An op can be in the list for each time it uses the value
      data.opSetInput(uses[i],newvn,slot);
  }
}

/// \param opc is the operation
/// \param in0 is the first input
/// \param in1 is the second input
/// \param follow is the operation to put the new one before
/// \param size is the number of bytes in the result, or 0 for as many as in the first input
/// \return the result
Varnode *MemoryLoop::newBinary(OpCode opc,Varnode *in0,Varnode *in1,PcodeOp *follow,int4 size)

{
  PcodeOp *op = data.newOp(2,follow->getAddr());
  data.opSetOpcode(op,opc);
  Varnode *res = data.newUniqueOut(size == 0 ? in0->getSize() : size,op);
  data.opSetInput(op,in0,0);
  data.opSetInput(op,in1,1);
  data.opInsertBefore(op,follow);
  return res;
}

Varnode *MemoryLoop::newResized(Varnode *vn,int4 size,PcodeOp *follow)

{
  if (vn->getSize() == size) return vn;
  if (vn->getSize() > size)
    return newBinary(CPUI_SUBPIECE,vn,data.newConstant(4,0),follow,size);
  PcodeOp *op = data.newOp(1,follow->getAddr());
  data.opSetOpcode(op,CPUI_INT_ZEXT);
  Varnode *res = data.newUniqueOut(size,op);
  data.opSetInput(op,vn,0);
  data.opInsertBefore(op,follow);
  return res;
}

/// \return the first operation of the loop that is not a MULTIEQUAL
PcodeOp *MemoryLoop::firstPlace(void) const

{
  list<PcodeOp *>::iterator iter = first->beginOp();
  while(iter != first->endOp() && (*iter)->code() == CPUI_MULTIEQUAL)
    ++iter;
  return (iter == first->endOp()) ? (PcodeOp *)0 : *iter;
}

bool StringEndLoop::findBlocks(BlockBasic *bl)

{
  Varnode *character;
  bool zeroOut;
  if (bl->sizeOut() != 2) return false;
  branch = bl->lastOp();
  if (!isZeroTest(branch,character,zeroOut)) return false;
  if (!character->isWritten() || character->getDef()->getParent() != bl || character->getDef()->code() != CPUI_LOAD) return false;
  load = character->getDef();
  exit = (BlockBasic *)(zeroOut ? bl->getTrueOut() : bl->getFalseOut());
  BlockBasic *back = (BlockBasic *)(zeroOut ? bl->getFalseOut() : bl->getTrueOut());
  if (!setBlocks(back,bl) || exit == first || exit == second) return false;
  return (first == second || countsLong());
}

/// REPNE SCASB also ends when a counter has reached zero. If that starts with the largest number there is, it
/// only means that there is no limit.
/// \return \b true if the first block does nothing but check such a counter
bool StringEndLoop::countsLong(void) const

{
  Varnode *counter;
  bool zeroOut;
  Value val;
  if (first->sizeOut() != 2 || !isZeroTest(first->lastOp(),counter,zeroOut)) return false;
  if ((zeroOut ? first->getTrueOut() : first->getFalseOut()) != exit) return false;
  if (!find(counter,val) || val.base != (Varnode *)0 || counter->getSize() < 4) return false;
  uintb mask = calc_mask(counter->getSize());
  return (val.offset == mask && val.step == mask);
}

/// \return \b true if something is used after the loop, and all of that is known
bool StringEndLoop::findResults(void)

{
  BlockBasic *blocks[2] = { first, second };
  for(int4 i=(first == second) ? 1 : 0;i<2;++i) {
    list<PcodeOp *>::iterator iter;
    for(iter=blocks[i]->beginOp();iter!=blocks[i]->endOp();++iter) {
      PcodeOp *op = *iter;
      if (op == load || op == blocks[i]->lastOp()) continue;
      if (op->isCall() || op->isBranch() || op->code() == CPUI_LOAD || op->code() == CPUI_STORE ||
	  op->code() == CPUI_INDIRECT || op->getOut() == (Varnode *)0)
	return false;
      Varnode *vn = op->getOut();
      if (vn->isAddrTied() || vn->isPersist()) return false;
      if (!isUsedOutside(vn,*this)) continue;
      Value val;
      if (!find(vn,val) || vn->getSize() > ptrSize) return false;
      results.emplace_back(vn,val);
    }
  }
  return !results.empty();
}

bool StringEndLoop::match(BlockBasic *bl)

{
  if (!findBlocks(bl)) return false;
  AddrSpace *spc = load->getIn(0)->getSpaceFromConst();
  if (spc != data.getArch()->getDefaultDataSpace() || spc->getWordSize() != 1) return false;
  int4 size = load->getOut()->getSize();
  if (size != 1 && size != data.getArch()->types->getSizeOfWChar()) return false;
  Varnode *ptr = load->getIn(1);
  if (!find(ptr,start,0) || start.step != size) return false;
  ptrSize = ptr->getSize();
  if (load->getOut()->isAddrTied()) return false;
  return findResults();
}

/// \param length is the length of the string
/// \param val is how a value changes in the loop
/// \param size is the number of bytes in the value
/// \param follow is the operation to put new ones before
/// \return the value in the last round
Varnode *StringEndLoop::buildResult(Varnode *length,const Value &val,int4 size,PcodeOp *follow)

{
  uintb mask = calc_mask(size);
  uintb step = val.step;
  uintb offset = val.offset;
  bool isNegated = false;
  if (val.base == (Varnode *)0 && signbit_negative(step,size)) {
    // Counts down, as REPNE SCASB does. The code that follows negates it, and then nothing is left of this.
    isNegated = true;
    step = (0 - step) & mask;
    offset = (0 - offset - 1) & mask;
  }
  Varnode *res = data.newConstant(size,offset);
  if (step != 0) {
    // The code that follows often subtracts one result from another, so equal parts have to be the same
    Varnode *&sum = sums[std::make_tuple(size,step,offset)];
    if (sum == (Varnode *)0) {
      sum = newResized(length,size,follow);
      if (step != 1)
	sum = newBinary(CPUI_INT_MULT,sum,data.newConstant(size,step),follow);
      if (offset != 0)
	sum = newBinary(CPUI_INT_ADD,sum,res,follow);
    }
    res = sum;
  }
  if (val.base != (Varnode *)0)
    res = (step == 0 && offset == 0) ? val.base : newBinary(CPUI_INT_ADD,val.base,res,follow);
  if (isNegated) {
    PcodeOp *op = data.newOp(1,follow->getAddr());
    data.opSetOpcode(op,CPUI_INT_NEGATE);
    Varnode *out = data.newUniqueOut(size,op);
    data.opSetInput(op,res,0);
    data.opInsertBefore(op,follow);
    res = out;
  }
  return res;
}

void StringEndLoop::transform(void)

{
  Architecture *glb = data.getArch();
  uint4 id = (load->getOut()->getSize() == 1) ? UserPcodeOp::BUILTIN_STRLEN : UserPcodeOp::BUILTIN_WCSLEN;
  glb->userops.registerBuiltin(id);
  PcodeOp *follow = firstPlace();
  Value from = start;
  from.step = 0;
  Varnode *ptr = buildResult((Varnode *)0,from,ptrSize,follow);
  PcodeOp *op = data.newOp(2,load->getAddr());
  data.opSetOpcode(op,CPUI_CALLOTHER);
  Varnode *length = data.newUniqueOut(ptrSize,op);
  data.opSetInput(op,data.newConstant(4,id),0);
  data.opSetInput(op,ptr,1);
  data.opInsertBefore(op,follow);
  for(int4 i=0;i<results.size();++i) {
    Varnode *vn = results[i].first;
    replaceOutside(vn,buildResult(length,results[i].second,vn->getSize(),follow));
  }
  if (isUsedOutside(load->getOut(),*this))
    replaceOutside(load->getOut(),data.newConstant(load->getOut()->getSize(),0));
  // Once through both blocks, and on
  if (first != second)
    data.removeBranch(first,first->getOutIndex(exit));
  data.removeBranch(second,second->getOutIndex(first));
}

/// \param vn is the address of a read or write in the loop
/// \param start will hold where the first one is
/// \return \b true if it moves on by one unit in each round
bool RepeatedStore::findPointer(Varnode *vn,Varnode *&start)

{
  if (!vn->isWritten() || vn->getDef()->code() != CPUI_MULTIEQUAL || vn->getDef()->getParent() != first)
    return false;
  uintb step;
  PcodeOp *op = vn->getDef();
  start = op->getIn(slotIn);
  if (isInside(start) || !findStep(op->getIn(1-slotIn),vn,step) || step != unit) return false;
  pointers.push_back(op);
  return true;
}

/// \return \b true if every operation in the loop belongs to the one instruction and has a known purpose
bool RepeatedStore::checkOps(void)

{
  list<PcodeOp *>::iterator iter;
  for(iter=first->beginOp();iter!=first->endOp();++iter) {
    PcodeOp *op = *iter;
    if (op->code() == CPUI_MULTIEQUAL) {
      if (op == counter || op == pointers[0] || op == pointers.back()) continue;
      Varnode *back = op->getIn(1-slotIn);
      if (!back->isWritten() || back->getDef()->code() != CPUI_INDIRECT) return false;
      if (back->getDef()->getParent() != second || back->getDef()->getIn(0) != op->getOut()) return false;
      if (back->loneDescend() != op) return false;
      effects.push_back(op);
    }
    else if (op->getAddr() != store->getAddr())
      return false;
    else if (op != first->lastOp() && op != first->lastOp()->getIn(1)->getDef())
      return false;
  }
  int4 found = 0;
  for(iter=second->beginOp();iter!=second->endOp();++iter) {
    PcodeOp *op = *iter;
    if (op->getAddr() != store->getAddr()) return false;
    switch(op->code()) {
      case CPUI_STORE:
	if (op != store) return false;
	break;
      case CPUI_LOAD:
	if (op != load) return false;
	break;
      case CPUI_INDIRECT:
	if (PcodeOp::getOpFromConst(op->getIn(1)->getAddr()) != store) return false;
	found += 1;
	break;
      case CPUI_COPY:
      case CPUI_INT_ADD:
      case CPUI_INT_SUB:
      case CPUI_PTRADD:
	if (isUsedOutside(op->getOut(),*this)) return false;
	break;
      case CPUI_BRANCH:
	break;
      default:
	return false;
    }
  }
  return (found == effects.size());
}

/// \param vn is an address
/// \param parts will hold everything that it is the sum of
/// \param depth is the number of operations to go back at most
void RepeatedStore::gatherParts(Varnode *vn,vector<Varnode *> &parts,int4 depth)

{
  if (vn->isConstant() || vn->isSpacebase()) return;
  parts.push_back(vn);
  if (depth == 0 || !vn->isWritten()) return;
  PcodeOp *op = vn->getDef();
  switch(op->code()) {
    case CPUI_INT_ADD:
    case CPUI_INT_SUB:
    case CPUI_PTRADD:
      gatherParts(op->getIn(0),parts,depth-1);
      gatherParts(op->getIn(1),parts,depth-1);
      break;
    case CPUI_COPY:
    case CPUI_PTRSUB:
    case CPUI_CAST:
      gatherParts(op->getIn(0),parts,depth-1);
      break;
    default:
      break;
  }
}

/// Code that unpacks data reads what it has just written, to repeat a pattern. memcpy would not do that.
/// \return \b true if one address is computed from the other
bool RepeatedStore::mayOverlap(void) const

{
  vector<Varnode *> parts,others;
  gatherParts(target,parts,6);
  gatherParts(source,others,6);
  for(int4 i=0;i<parts.size();++i)
    if (parts[i] == source) return true;
  for(int4 i=0;i<others.size();++i)
    if (others[i] == target) return true;
  return false;
}

/// \return \b true if every byte gets the same value
bool RepeatedStore::findFill(void)

{
  source = store->getIn(2);
  if (isInside(source)) return false;
  if (unit == 1) return true;
  uintb val;
  if (!isConstant(source,val)) return false;
  for(int4 i=1;i<unit;++i)
    if (((val >> (8*i)) & 0xff) != (val & 0xff)) return false;
  return true;
}

bool RepeatedStore::match(BlockBasic *bl)

{
  if (bl->sizeIn() != 1 || bl->sizeOut() != 1 || bl->getIn(0) != bl->getOut(0)) return false;
  if (!setBlocks((BlockBasic *)bl->getIn(0),bl) || first == second || first->sizeOut() != 2) return false;
  list<PcodeOp *>::iterator iter;
  for(iter=bl->beginOp();iter!=bl->endOp();++iter) {
    if ((*iter)->code() == CPUI_STORE)
      store = *iter;
    else if ((*iter)->code() == CPUI_LOAD)
      load = *iter;
  }
  if (store == (PcodeOp *)0) return false;
  AddrSpace *spc = store->getIn(0)->getSpaceFromConst();
  if (spc->getWordSize() != 1) return false;
  unit = store->getIn(2)->getSize();
  if (unit > sizeof(uintb) || !findPointer(store->getIn(1),target)) return false;
  if (load != (PcodeOp *)0) {
    if (load->getOut() != store->getIn(2) || load->getOut()->loneDescend() != store) return false;
    if (load->getIn(0)->getSpaceFromConst() != spc || !findPointer(load->getIn(1),source)) return false;
    if (mayOverlap()) return false;
  }
  else if (!findFill())
    return false;

  Varnode *left;
  bool zeroOut;
  uintb step;
  if (!isZeroTest(first->lastOp(),left,zeroOut)) return false;
  if ((zeroOut ? first->getFalseOut() : first->getTrueOut()) != second) return false;
  if (!left->isWritten() || left->getDef()->code() != CPUI_MULTIEQUAL || left->getSize() < 4) return false;
  counter = left->getDef();
  if (counter->getParent() != first) return false;
  count = counter->getIn(slotIn);
  if (isInside(count) || !findStep(counter->getIn(1-slotIn),left,step)) return false;
  if (step != calc_mask(left->getSize())) return false;
  return checkOps();
}

void RepeatedStore::transform(void)

{
  Architecture *glb = data.getArch();
  uint4 id = (load != (PcodeOp *)0) ? UserPcodeOp::BUILTIN_COPY : UserPcodeOp::BUILTIN_MEMSET;
  UserPcodeOp *userop = glb->userops.registerBuiltin(id);
  PcodeOp *follow = firstPlace();
  int4 size = target->getSize();
  Datatype *lengthType = glb->types->getBase(size,TYPE_UINT);

  Varnode *length;
  uintb val;
  if (isConstant(count,val))
    length = data.newConstant(size,(val * unit) & calc_mask(size));
  else {
    length = newResized(count,size,follow);
    if (length != count)
      length->updateType(lengthType);
    if (unit != 1) {
      Varnode *factor = data.newConstant(size,unit);
      factor->updateType(lengthType);
      length = newBinary(CPUI_INT_MULT,length,factor,follow);
    }
  }
  if (length != count)
    length->updateType(lengthType);

  // The pointers go on from the end, and nothing is left to count
  for(int4 i=0;i<pointers.size();++i) {
    Varnode *vn = pointers[i]->getOut();
    if (!isUsedOutside(vn,*this)) continue;
    Varnode *end = newBinary(CPUI_INT_ADD,pointers[i]->getIn(slotIn),length,follow);
    end->updateType(vn->getType());
    ends.push_back(end->getDef());
    replaceOutside(vn,end);
  }
  if (isUsedOutside(counter->getOut(),*this))
    replaceOutside(counter->getOut(),data.newConstant(counter->getOut()->getSize(),0));

  call = data.newOp(4,store->getAddr());
  data.opSetOpcode(call,CPUI_CALLOTHER);
  data.opSetInput(call,data.newConstant(4,id),0);
  data.opSetInput(call,target,1);
  Varnode *value = source;
  if (load == (PcodeOp *)0 && isConstant(source,val)) {
    value = data.newConstant(1,val & 0xff);
    value->updateType(userop->getInputLocal(call,2));
  }
  data.opSetInput(call,value,2);
  data.opSetInput(call,length,3);
  data.opInsertBefore(call,follow);

  PcodeOp *test = first->lastOp()->getIn(1)->getDef();
  data.removeBranch(first,first->getOutIndex(second));
  data.removeUnreachableBlocks(false,true);
  data.opDestroy(test);
  // What the writes could affect is now affected by the call
  for(int4 i=0;i<effects.size();++i) {
    PcodeOp *op = effects[i];
    Varnode *before = op->getIn(0);
    Varnode *after = op->getOut();
    data.opUnsetOutput(op);
    data.opDestroy(op);
    PcodeOp *indirect = data.newOp(2,call->getAddr());
    data.opSetOpcode(indirect,CPUI_INDIRECT);
    data.opSetOutput(indirect,after);
    data.opSetInput(indirect,before,0);
    data.opSetInput(indirect,data.newVarnodeIop(call),1);
    data.opInsertBefore(indirect,call);
    effects[i] = indirect;
  }
  data.opDestroy(counter);
  data.opDestroy(pointers[0]);
  if (pointers.size() > 1 && pointers[1] != pointers[0])
    data.opDestroy(pointers[1]);
  if (count->isWritten() && count->getDef()->code() == CPUI_COPY && count->hasNoDescend()) {
    data.opDestroy(count->getDef());
    count = length;
  }
}

/// Compilers copy whole words first, and then what is left: n / 4 words and n % 4 bytes.
/// \param before is an earlier one in the same function, which has been replaced already
/// \return \b true if this one does the work of both now
bool RepeatedStore::absorb(RepeatedStore &before)

{
  if (before.call == (PcodeOp *)0 || unit != 1 || (before.load == (PcodeOp *)0) != (load == (PcodeOp *)0))
    return false;
  if (!count->isWritten() || !before.count->isWritten()) return false;
  PcodeOp *rest = count->getDef();
  PcodeOp *words = before.count->getDef();
  if (rest->code() != CPUI_INT_AND || words->code() != CPUI_INT_RIGHT) return false;
  if (!rest->getIn(1)->isConstant() || rest->getIn(1)->getOffset() != before.unit - 1) return false;
  if (!words->getIn(1)->isConstant() || (((uintb)1) << words->getIn(1)->getOffset()) != before.unit) return false;
  Varnode *total = rest->getIn(0);
  if (total != words->getIn(0) || total->isFree()) return false;

  // This one has to go on exactly where the other one stopped, and nothing else may need to know where that is
  int4 numPointers = (load == (PcodeOp *)0) ? 1 : 2;
  if (before.ends.size() != numPointers) return false;
  for(int4 i=0;i<numPointers;++i) {
    Varnode *end = before.ends[i]->getOut();
    if (call->getIn(1+i) != end || end->loneDescend() != call) return false;
  }
  if (load == (PcodeOp *)0) {
    Varnode *value = call->getIn(2);
    Varnode *other = before.call->getIn(2);
    if (value != other && (!value->isConstant() || !other->isConstant() || value->getOffset() != other->getOffset()))
      return false;
  }

  // Nothing between them may read or write memory
  PcodeOp *op = call;
  int4 numEffects = 0;
  for(;;) {
    PcodeOp *prev = op->previousOp();
    const FlowBlock *bl = op->getParent();
    while(prev == (PcodeOp *)0) {
      if (bl->sizeIn() != 1 || bl->getIn(0)->sizeOut() != 1) return false;
      bl = bl->getIn(0);
      prev = bl->lastOp();
    }
    op = prev;
    if (op == before.call) break;
    if (op->isCall() || op->code() == CPUI_LOAD || op->code() == CPUI_STORE) return false;
    if (op->code() == CPUI_INDIRECT) numEffects += 1;
  }
  if (numEffects != effects.size()) return false;
  vector<PcodeOp *> followed;
  for(int4 i=0;i<effects.size();++i) {
    Varnode *vn = effects[i]->getIn(0);
    if (!vn->isWritten()) continue;
    if (find_if(before.effects.begin(),before.effects.end(),
		[vn](PcodeOp *effect) { return effect == vn->getDef(); }) == before.effects.end()) continue;
    if (vn->loneDescend() != effects[i]) return false;
    followed.push_back(effects[i]);
  }
  if (followed.size() != before.effects.size()) return false;

  for(int4 i=0;i<followed.size();++i) {
    PcodeOp *effect = followed[i]->getIn(0)->getDef();
    data.opSetInput(followed[i],effect->getIn(0),0);
    data.opDestroy(effect);
  }
  for(int4 i=0;i<numPointers;++i)
    data.opSetInput(call,before.call->getIn(1+i),1+i);
  target = before.target;
  source = before.source;
  Varnode *length = newResized(total,target->getSize(),call);
  if (length != total)
    length->updateType(call->getIn(3)->getType());
  data.opSetInput(call,length,3);
  vector<PcodeOp *> unused;
  for(int4 i=0;i<numPointers;++i)
    data.opDestroy(before.ends[i]);
  data.opDestroyRecursive(before.call,unused);
  before.call = (PcodeOp *)0;
  if (count->hasNoDescend() && count->isWritten())
    data.opDestroy(count->getDef());
  return true;
}

int4 ActionStringLength::apply(Funcdata &data)

{
  for(int4 i=0;i<data.getBasicBlocks().getSize();++i) {
    StringEndLoop loop(data);
    if (loop.match((BlockBasic *)data.getBasicBlocks().getBlock(i))) {
      loop.transform();
      count += 1;
      i = -1;		// The order of the blocks may be another one now
    }
  }
  return 0;
}

int4 ActionRepeatedStore::apply(Funcdata &data)

{
  vector<RepeatedStore> replaced;
  for(int4 i=0;i<data.getBasicBlocks().getSize();++i) {
    RepeatedStore loop(data);
    if (loop.match((BlockBasic *)data.getBasicBlocks().getBlock(i))) {
      loop.transform();
      replaced.push_back(loop);
      count += 1;
      i = -1;		// The order of the blocks may be another one now
    }
  }
  for(int4 i=0;i<replaced.size();++i)
    for(int4 j=0;j<replaced.size();++j)
      if (i != j && replaced[i].absorb(replaced[j])) break;
  return 0;
}

} // End namespace ghidra
