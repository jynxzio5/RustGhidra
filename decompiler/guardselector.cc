// Part of rustGhidra, under the Apache License 2.0.
#include "guardselector.hh"
#include "funcdata.hh"

namespace ghidra {

/// Below this number, creating all INDIRECTs takes less than half a second.
const uint8 GuardSelector::threshold = 50000;

const uint8 GuardSelector::never = ~((uint8)0);

GuardSelector::Point::Point(PcodeOp *o)

{
  op = o;
  block = o->getParent()->getIndex();
}

bool GuardSelector::Point::operator<(const Point &op2) const

{
  if (block != op2.block) return (block < op2.block);
  return (op->getSeqNum().getOrder() < op2.op->getSeqNum().getOrder());
}

GuardSelector::Event::Event(PcodeOp *op,Kind k)

{
  block = op->getParent()->getIndex();
  kind = k;
  when = moment(op,k != read && k != hold);
}

bool GuardSelector::Event::operator<(const Event &op2) const

{
  if (block != op2.block) return (block < op2.block);
  return (when < op2.when);
}

/// An op reads its inputs before it writes. An INDIRECT happens together with the op that causes it.
/// The numbering changes when ops are inserted, although their sequence stays the same, so the result
/// is only valid until then.
/// \param op is the op that reads or writes
/// \param isWrite is \b true for the moment of writing
/// \return a number that orders reads and writes within one block
uint8 GuardSelector::moment(PcodeOp *op,bool isWrite)

{
  if (op->code() == CPUI_INDIRECT && op->getIn(1)->getSpace()->getType() == IPTR_IOP) {
    PcodeOp *cause = PcodeOp::getOpFromConst(op->getIn(1)->getAddr());
    if (!cause->isDead() && cause->getParent() == op->getParent())
      op = cause;
  }
  return ((uint8)op->getSeqNum().getOrder()) * 2 + (isWrite ? 1 : 0);
}

/// Registers are not affected through pointers, and what a call does to them is known for most.
/// \param fd is the function
/// \param spc is the address space
/// \return \b true for the stack and for global memory
bool GuardSelector::isSelectable(const Funcdata *fd,AddrSpace *spc)

{
  return (spc->getType() == IPTR_SPACEBASE || spc == fd->getArch()->getDefaultDataSpace());
}

void GuardSelector::prepare(void)

{
  prepared = true;
  points.clear();
  pointIndex.clear();
  for(int4 i=0;i<fd->numCalls();++i)
    points.push_back(Point(fd->getCallSpecs(i)->getOp()));
  list<PcodeOp *>::const_iterator iter,enditer;
  enditer = fd->endOp(CPUI_STORE);
  for(iter=fd->beginOp(CPUI_STORE);iter!=enditer;++iter) {
    if (!(*iter)->isDead())
      points.push_back(Point(*iter));
  }
  sort(points.begin(),points.end());
  snapshots.push_back(vector<SeqNum>());
  vector<SeqNum> &shot( snapshots.back() );
  shot.reserve(points.size());
  for(int4 i=0;i<points.size();++i) {
    pointIndex[points[i].op->getTime()] = i;
    shot.push_back(points[i].op->getSeqNum());
  }
  int4 num = fd->getBasicBlocks().getSize();
  epoch = 0;
  eventStart.assign(num,0);
  eventMark.assign(num,0);
  liveOut.assign(num,0);
  reached.assign(num,0);
}

/// \param disjoint is the list of ranges that the pass is about to link
void GuardSelector::startPass(TaskList &disjoint)

{
  prepared = false;
  selecting = false;
  uint8 ranges = 0;
  for(TaskList::iterator iter=disjoint.begin();iter!=disjoint.end();++iter) {
    if ((*iter).newAddresses() && isSelectable(fd,(*iter).addr.getSpace()))
      ranges += 1;
  }
  uint8 num = fd->numCalls();
  list<PcodeOp *>::const_iterator iter;
  for(iter=fd->beginOp(CPUI_STORE);iter!=fd->endOp(CPUI_STORE);++iter)
    num += 1;
  enabled = (ranges * num >= threshold);
}

/// \param addr is the start of the range
/// \param size is the number of bytes in the range
/// \param isNew is \b false if the range was processed in an earlier pass and has new reads or writes
/// \return \b true if the ops that affect the range should be passed to addCandidate()
bool GuardSelector::startRange(const Address &addr,int4 size,bool isNew)

{
  selecting = false;
  if (!isSelectable(fd,addr.getSpace())) return false;
  if (isNew) {
    // The range replaces all smaller ones
    map<Address,Record>::iterator iter = records.lower_bound(addr);
    while(iter != records.end() && (*iter).first.getSpace() == addr.getSpace() &&
	  (*iter).first.getOffset() - addr.getOffset() < size)
      records.erase(iter++);
    if (!enabled) return false;
  }
  if (!prepared)
    prepare();
  epoch += 1;
  calls.clear();
  stores.clear();
  events.clear();
  takeAll = false;
  selecting = true;
  return true;
}

bool GuardSelector::isRevisit(const Address &addr,int4 size) const

{
  map<Address,Record>::const_iterator iter = records.find(addr);
  return (iter != records.end() && (*iter).second.size == size);
}

void GuardSelector::addCandidate(PcodeOp *op)

{
  unordered_map<uintm,int4>::const_iterator iter = pointIndex.find(op->getTime());
  if (iter == pointIndex.end())
    throw LowlevelError("Missing op in the list of calls and STOREs");
  if (op->code() == CPUI_STORE)
    stores.push_back((*iter).second);
  else
    calls.push_back((*iter).second);
}

/// \param addr is the start of the range
/// \param res will hold the ops that still exist
void GuardSelector::addLeftOut(const Address &addr,vector<PcodeOp *> &res) const

{
  const Record &rec( (*records.find(addr)).second );
  const vector<SeqNum> &shot( snapshots[rec.snapshot] );
  AddrSpace *spc = addr.getSpace();
  for(int4 i=0;i<shot.size();++i) {
    if (binary_search(rec.done.begin(),rec.done.end(),shot[i].getTime())) continue;
    PcodeOp *op = fd->findOp(shot[i]);
    if (op == (PcodeOp *)0 || op->isDead()) continue;
    if (op->code() == CPUI_STORE) {
      AddrSpace *storeSpace = op->getIn(0)->getSpaceFromConst();
      if (storeSpace != spc && (storeSpace != spc->getContain() || !op->usesSpacebasePtr())) continue;
    }
    else if (!op->isCall()) continue;
    res.push_back(op);
  }
}

/// Reads that were linked in an earlier pass are not included.
/// \param addr is the start of the range
/// \param size is the number of bytes in the range
/// \param write is the list of all writes to the range
/// \return \b false if the reads can not be ordered
bool GuardSelector::collectEvents(const Address &addr,int4 size,const vector<Varnode *> &write)

{
  VarnodeLocSet::const_iterator iter,enditer;
  enditer = fd->endLoc(size,addr);
  for(iter=fd->beginLoc(size,addr);iter!=enditer;++iter) {
    Varnode *vn = *iter;
    if (vn->isHeritageKnown()) continue;
    list<PcodeOp *>::const_iterator oiter;
    for(oiter=vn->beginDescend();oiter!=vn->endDescend();++oiter) {
      PcodeOp *op = *oiter;
      if (op->code() == CPUI_MULTIEQUAL || op->getParent() == (BlockBasic *)0) return false;
      events.push_back(Event(op,Event::read));
    }
  }
  for(int4 i=0;i<write.size();++i) {
    PcodeOp *op = write[i]->getDef();
    if (op->getParent() == (BlockBasic *)0) return false;
    Event::Kind kind = Event::write;
    if (op->code() == CPUI_MULTIEQUAL)
      kind = Event::merge;
    else if (op->code() == CPUI_INDIRECT && !op->isIndirectCreation())
      kind = op->isIndirectStore() ? Event::store : Event::call;
    events.push_back(Event(op,kind));
  }
  return true;
}

void GuardSelector::sortEvents(void)

{
  sort(events.begin(),events.end());
  for(int4 i=0;i<events.size();++i) {
    int4 block = events[i].block;
    if (i != 0 && events[i-1].block == block) continue;
    eventMark[block] = epoch;
    eventStart[block] = i;
  }
}

int4 GuardSelector::callIndex(int4 block,uint8 when) const

{
  int4 min = 0;
  int4 max = calls.size();
  while(min < max) {
    int4 mid = (min + max) / 2;
    const Point &point( points[calls[mid]] );
    if (point.block < block || (point.block == block && moment(point.op,true) <= when))
      min = mid + 1;
    else
      max = mid;
  }
  return min;
}

/// \param block is the index of the block
/// \param after is the moment to start from
/// \param before is the moment to stop at
/// \return the first call that affects the range between the two moments, or -1
int4 GuardSelector::firstCall(int4 block,uint8 after,uint8 before) const

{
  int4 pos = callIndex(block,after);
  if (pos == calls.size()) return -1;
  const Point &point( points[calls[pos]] );
  if (point.block != block || moment(point.op,true) >= before) return -1;
  return calls[pos];
}

/// \param block is the index of the block
/// \param after is the moment to stop at
/// \param before is the moment to start from
/// \return the last call that affects the range between the two moments, or -1
int4 GuardSelector::lastCall(int4 block,uint8 after,uint8 before) const

{
  int4 pos = callIndex(block,before-1);
  if (pos == 0) return -1;
  const Point &point( points[calls[pos-1]] );
  if (point.block != block || moment(point.op,true) <= after) return -1;
  return calls[pos-1];
}

bool GuardSelector::isLiveAfter(const Point &point) const

{
  if (eventMark[point.block] == epoch) {
    uint8 when = moment(point.op,true);
    for(int4 i=eventStart[point.block];i<events.size() && events[i].block == point.block;++i) {
      if (events[i].when > when)
	return events[i].isRead();
    }
  }
  return (liveOut[point.block] == epoch);
}

bool GuardSelector::isLiveIn(int4 block) const

{
  if (takeAll) return true;
  if (eventMark[block] == epoch)
    return events[eventStart[block]].isRead();
  return (liveOut[block] == epoch);
}

/// The search is \e open where the next call is the first one after a read or write.
/// \param block is the index of the block
/// \param isOpen is \b true if the search is open at the start of the block
/// \param result will hold the calls that were found
/// \return \b true if the search is still open at the end of the block
bool GuardSelector::searchBlock(int4 block,bool isOpen,vector<int4> &result) const

{
  uint8 last = 0;
  if (eventMark[block] == epoch) {
    for(int4 i=eventStart[block];i<events.size() && events[i].block == block;++i) {
      const Event &event( events[i] );
      if (isOpen) {
	int4 point = firstCall(block,last,event.when);
	if (point >= 0) {
	  result.push_back(point);
	  isOpen = false;
	}
      }
      last = event.when;
      if (event.isRead() || event.kind == Event::write)
	isOpen = true;
      else if (event.kind == Event::call)
	isOpen = false;
    }
  }
  if (isOpen) {
    int4 point = firstCall(block,last,never);
    if (point >= 0) {
      result.push_back(point);
      isOpen = false;
    }
  }
  return isOpen;
}

/// \param joins is the list of blocks where different values of the range meet
/// \param result will hold the calls that were found
void GuardSelector::findFirstCalls(const vector<FlowBlock *> &joins,vector<int4> &result)

{
  const BlockGraph &graph( fd->getBasicBlocks() );
  vector<int4> work;
  uint4 mark = epoch * 2;
  for(int4 i=0;i<joins.size();++i) {
    int4 block = joins[i]->getIndex();
    if (reached[block] == mark) continue;
    reached[block] = mark;
    if (searchBlock(block,true,result))
      work.push_back(block);
  }
  for(int4 i=0;i<events.size();++i) {
    int4 block = events[i].block;
    if (i != 0 && events[i-1].block == block) continue;
    if (searchBlock(block,false,result))
      work.push_back(block);
  }
  while(!work.empty()) {
    const FlowBlock *bl = graph.getBlock(work.back());
    work.pop_back();
    for(int4 i=0;i<bl->sizeOut();++i) {
      int4 block = bl->getOut(i)->getIndex();
      if (reached[block] == mark) continue;
      reached[block] = mark;
      if (searchBlock(block,true,result))
	work.push_back(block);
    }
  }
}

/// The search is \e open where the previous call is the last one before a read or write.
/// \param block is the index of the block
/// \param isOpen is \b true if the search is open at the end of the block
/// \param result will hold the calls that were found
/// \return \b true if the search is still open at the start of the block
bool GuardSelector::searchBlockBack(int4 block,bool isOpen,vector<int4> &result) const

{
  uint8 last = never;
  if (eventMark[block] == epoch) {
    int4 start = eventStart[block];
    int4 stop = start;
    while(stop < events.size() && events[stop].block == block)
      stop += 1;
    for(int4 i=stop-1;i>=start;--i) {
      const Event &event( events[i] );
      if (isOpen) {
	int4 point = lastCall(block,event.when,last);
	if (point >= 0) {
	  result.push_back(point);
	  isOpen = false;
	}
      }
      last = event.when;
      if (event.isRead() || event.kind == Event::write)
	isOpen = true;
      else if (event.kind == Event::merge || event.kind == Event::call)
	isOpen = false;
    }
  }
  if (isOpen) {
    int4 point = lastCall(block,0,last);
    if (point >= 0) {
      result.push_back(point);
      isOpen = false;
    }
  }
  return isOpen;
}

void GuardSelector::findLastCalls(vector<int4> &result)

{
  const BlockGraph &graph( fd->getBasicBlocks() );
  vector<int4> work;
  uint4 mark = epoch * 2 + 1;
  for(int4 i=0;i<events.size();++i) {
    int4 block = events[i].block;
    if (i != 0 && events[i-1].block == block) continue;
    if (searchBlockBack(block,false,result))
      work.push_back(block);
  }
  while(!work.empty()) {
    const FlowBlock *bl = graph.getBlock(work.back());
    work.pop_back();
    for(int4 i=0;i<bl->sizeIn();++i) {
      int4 block = bl->getIn(i)->getIndex();
      if (reached[block] == mark) continue;
      reached[block] = mark;
      if (searchBlockBack(block,true,result))
	work.push_back(block);
    }
  }
}

void GuardSelector::markLive(void)

{
  const BlockGraph &graph( fd->getBasicBlocks() );
  vector<int4> work;
  for(int4 i=0;i<events.size();++i) {
    if (i != 0 && events[i-1].block == events[i].block) continue;
    if (events[i].isRead())
      work.push_back(events[i].block);
  }
  while(!work.empty()) {
    const FlowBlock *bl = graph.getBlock(work.back());
    work.pop_back();
    for(int4 i=0;i<bl->sizeIn();++i) {
      int4 block = bl->getIn(i)->getIndex();
      if (liveOut[block] == epoch) continue;
      liveOut[block] = epoch;
      if (eventMark[block] != epoch)	// Otherwise either stopped by a write, or already in the list
	work.push_back(block);
    }
  }
}

/// \param addr is the start of the range
/// \param size is the number of bytes in the range
/// \param write is the list of all writes to the range
/// \param joins is the list of blocks where different values of the range meet
/// \param res will hold the candidates that need an INDIRECT
void GuardSelector::select(const Address &addr,int4 size,const vector<Varnode *> &write,const vector<FlowBlock *> &joins,
			   vector<PcodeOp *> &res)

{
  vector<int4> result;
  sort(calls.begin(),calls.end());
  if (collectEvents(addr,size,write)) {
    sortEvents();
    findFirstCalls(joins,result);
    findLastCalls(result);
    sort(result.begin(),result.end());
    result.erase(unique(result.begin(),result.end()),result.end());
    for(int4 i=0;i<result.size();++i)
      events.push_back(Event(points[result[i]].op,Event::hold));
    sortEvents();
    markLive();
    for(int4 i=0;i<stores.size();++i) {
      if (isLiveAfter(points[stores[i]]))
	result.push_back(stores[i]);
    }
    sort(result.begin(),result.end());
  }
  else {
    takeAll = true;
    result = calls;
    result.insert(result.end(),stores.begin(),stores.end());
    sort(result.begin(),result.end());
  }
  map<Address,Record>::iterator iter = records.find(addr);
  if (iter == records.end() && result.size() < calls.size() + stores.size()) {
    iter = records.insert(pair<const Address,Record>(addr,Record())).first;
    (*iter).second.size = size;
    (*iter).second.snapshot = snapshots.size()-1;
  }
  for(int4 i=0;i<result.size();++i) {
    PcodeOp *op = points[result[i]].op;
    res.push_back(op);
    if (iter != records.end())
      (*iter).second.done.push_back(op->getTime());
  }
  if (iter != records.end())
    sort((*iter).second.done.begin(),(*iter).second.done.end());
}

} // End namespace ghidra
