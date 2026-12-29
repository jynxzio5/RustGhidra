// Part of rustGhidra, under the Apache License 2.0.
/// \file guardselector.hh
/// \brief Leaves out INDIRECTs and MULTIEQUALs that make no difference, for large functions
#ifndef __GUARDSELECTOR_HH__
#define __GUARDSELECTOR_HH__

#include "block.hh"
#include <unordered_map>

namespace ghidra {

class Funcdata;
class TaskList;

/// \brief Decides which calls and STOREs need an INDIRECT for a given address range
///
/// Normally every range in memory gets an INDIRECT at every call and at every STORE that might affect it.
/// Their number is the product of the two, which reaches many millions in functions that make thousands of calls,
/// although hardly any of them has an influence on the result. This class finds the ones that have:
///   - The first calls after every read or write of the range, and after every point where different values meet.
///     They mark the point from which the value may be a different one, and keep the value that was written before
///     from being removed. Further calls add nothing to this, until there is another read or write.
///   - The last calls before every read or write. A value that is copied to or from the range may be merged with it,
///     which must not make it look as if the copy happened before a call that could still change or read the range.
///   - Any STORE after which the value can still be read. Each may later turn out to write to the range, or not
///     to affect it, so one can not stand in for another.
///
/// The same information says which blocks need a MULTIEQUAL for the range. What is left out is remembered,
/// because a later pass may discover another read of the same range.
class GuardSelector {
  /// \brief A call or STORE that may affect memory
  struct Point {
    PcodeOp *op;		///< The call or STORE
    int4 block;			///< Index of the block containing the op
    Point(PcodeOp *o);		///< Constructor
    bool operator<(const Point &op2) const;	///< Order by block, then by position in the block
  };
  /// \brief A read or write of the range
  struct Event {
    /// \brief The different kinds of events
    enum Kind {
      read,			///< The value is read
      hold,			///< The value is read by an INDIRECT that is about to be created
      write,			///< All of the range is overwritten
      merge,			///< A MULTIEQUAL from an earlier pass
      call,			///< The INDIRECT of a call
      store			///< The INDIRECT of a STORE
    };
    int4 block;			///< Index of the block
    Kind kind;			///< What happens
    uint8 when;			///< The moment within the block
    Event(PcodeOp *op,Kind k);	///< Constructor
    bool isRead(void) const { return (kind == read || kind == hold); }	///< Is the value before this event needed
    bool operator<(const Event &op2) const;	///< Order by block, then by moment
  };
  /// \brief What was done for a range in earlier passes
  struct Record {
    int4 size;			///< Number of bytes in the range
    int4 snapshot;		///< Index of the list of ops that were considered
    vector<uintm> done;		///< Sorted ids of those that have been given an INDIRECT
  };
  static const uint8 threshold;	///< Number of INDIRECTs from which it pays to select
  static const uint8 never;	///< A moment after all others
  Funcdata *fd;			///< The function
  vector<Point> points;		///< All ops that may affect memory, in order
  unordered_map<uintm,int4> pointIndex;	///< From the unique id of an op to its point
  vector<vector<SeqNum> > snapshots;	///< The points of previous passes
  map<Address,Record> records;	///< Ranges with points that were left out
  bool enabled;			///< Is it worthwhile in the current pass
  bool prepared;		///< Has \b points been calculated for the current pass
  bool selecting;		///< Is \b this being used for the current range
  bool takeAll;			///< Are all candidates needed for the current range
  vector<int4> calls;		///< Calls that affect the current range
  vector<int4> stores;		///< STOREs that affect the current range
  vector<Event> events;		///< Reads and writes of the current range
  vector<int4> eventStart;	///< Index of the first event for each block, if marked
  vector<uint4> eventMark;	///< Equal to \b epoch for blocks that have events
  vector<uint4> liveOut;	///< Equal to \b epoch for blocks at whose end the value is still needed
  vector<uint4> reached;	///< Equal to \b epoch for blocks that have been searched from their start
  uint4 epoch;			///< Current value for marks
  static uint8 moment(PcodeOp *op,bool isWrite);
  static bool isSelectable(const Funcdata *fd,AddrSpace *spc);	///< Can INDIRECTs be left out for the space
  void prepare(void);		///< Find all points of the current pass
  bool collectEvents(const Address &addr,int4 size,const vector<Varnode *> &write);
  void sortEvents(void);	///< Sort the events and index them by block
  int4 callIndex(int4 block,uint8 when) const;	///< Get the position in \b calls of the first one after the given moment
  int4 firstCall(int4 block,uint8 after,uint8 before) const;
  int4 lastCall(int4 block,uint8 after,uint8 before) const;
  bool isLiveAfter(const Point &point) const;	///< Is the value needed after the given op
  bool isLiveIn(int4 block) const;	///< Is the value at the start of the block needed
  bool searchBlock(int4 block,bool isOpen,vector<int4> &result) const;
  void findFirstCalls(const vector<FlowBlock *> &joins,vector<int4> &result);	///< Find the first calls after every read and write
  bool searchBlockBack(int4 block,bool isOpen,vector<int4> &result) const;
  void findLastCalls(vector<int4> &result);	///< Find the last calls before every read and write
  void markLive(void);		///< Mark all blocks at whose end the value is needed
public:
  GuardSelector(Funcdata *f) { fd = f; epoch = 0; enabled = prepared = selecting = takeAll = false; }	///< Constructor
  void startPass(TaskList &disjoint);	///< Decide whether to select in the coming pass
  bool startRange(const Address &addr,int4 size,bool isNew);	///< Start on a range
  void endRange(void) { selecting = false; }	///< Done with the current range
  bool isSelecting(void) const { return selecting; }	///< Is a selection being made for the current range
  bool isRevisit(const Address &addr,int4 size) const;	///< Was something left out for the given range
  void addCandidate(PcodeOp *op);	///< The given op affects the current range
  void addLeftOut(const Address &addr,vector<PcodeOp *> &res) const;	///< Get the ops that were left out for a range
  void select(const Address &addr,int4 size,const vector<Varnode *> &write,const vector<FlowBlock *> &joins,
	      vector<PcodeOp *> &res);
  bool needsMultiequal(const FlowBlock *bl) const { return !selecting || isLiveIn(bl->getIndex()); }	///< Does the block need a MULTIEQUAL
  void clear(void) { snapshots.clear(); records.clear(); enabled = prepared = selecting = false; }	///< Forget everything
};

} // End namespace ghidra
#endif
