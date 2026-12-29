// Part of rustGhidra, under the Apache License 2.0.
/// \file memoryloops.hh
/// \brief Shows loops that compilers make out of strlen, memcpy and memset as what they were
#ifndef __MEMORYLOOPS_HH__
#define __MEMORYLOOPS_HH__

#include "funcdata.hh"
#include <map>
#include <tuple>

namespace ghidra {

/// \brief A loop of one or two blocks, and how its values change from one round to the next
///
/// The first block is the only way in. If there is a second one, it is the only way back to the first.
class MemoryLoop {
public:
  /// \brief A value in the loop: base + offset + step * (number of rounds before this one)
  struct Value {
    Varnode *base;		///< Something that does not change in the loop, or null
    uintb offset;		///< A constant
    uintb step;			///< What is added in each round
  };
protected:
  Funcdata &data;		///< The function
  BlockBasic *first;		///< Where the loop begins
  BlockBasic *second;		///< Where it goes back from. Can be the same
  int4 slotIn;			///< Which way into the first block comes from outside
  bool isInside(const PcodeOp *op) const { return (op->getParent() == first || op->getParent() == second); }
  bool isInside(const Varnode *vn) const { return (vn->isWritten() && isInside(vn->getDef())); }
  bool setBlocks(BlockBasic *f,BlockBasic *s);
  bool findStep(Varnode *vn,Varnode *start,uintb &step) const;
  bool find(Varnode *vn,Value &res,int4 depth=0) const;
  static bool isConstant(const Varnode *vn,uintb &val);	///< Find out if a value is a constant
  static bool isZeroTest(PcodeOp *branch,Varnode *&tested,bool &zeroOut);
  static bool isUsedOutside(Varnode *vn,const MemoryLoop &loop);
  void replaceOutside(Varnode *vn,Varnode *newvn);
  Varnode *newBinary(OpCode opc,Varnode *in0,Varnode *in1,PcodeOp *follow,int4 size=0);
  Varnode *newResized(Varnode *vn,int4 size,PcodeOp *follow);
  PcodeOp *firstPlace(void) const;
  MemoryLoop(Funcdata &fd) : data(fd) { first = second = (BlockBasic *)0; slotIn = 0; }	///< Constructor
};

/// \brief A loop that looks for the zero at the end of a string
///
/// Compilers write these with a counter or a pointer, or use the x86 instruction REPNE SCASB. The loop is replaced
/// with a call of strlen, and whatever is used after it with an expression in terms of the length.
class StringEndLoop : public MemoryLoop {
  PcodeOp *branch;		///< The decision after a character
  PcodeOp *load;		///< Reads the character
  Value start;			///< Where the string begins
  int4 ptrSize;			///< Number of bytes in its address
  BlockBasic *exit;		///< Where it goes on after the loop
  vector<pair<Varnode *,Value> > results;	///< Values that are used after the loop
  map<std::tuple<int4,uintb,uintb>,Varnode *> sums;	///< Lengths with a factor and an offset: size, factor, offset
  bool findBlocks(BlockBasic *bl);
  bool countsLong(void) const;
  bool findResults(void);
  Varnode *buildResult(Varnode *length,const Value &val,int4 size,PcodeOp *follow);
public:
  StringEndLoop(Funcdata &fd) : MemoryLoop(fd) { branch = load = (PcodeOp *)0; exit = (BlockBasic *)0; ptrSize = 0; }	///< Constructor
  bool match(BlockBasic *bl);	///< Is this block the end of such a loop
  void transform(void);		///< Replace the loop
};

/// \brief An instruction that copies or fills memory by repeating itself, such as REP MOVSB
///
/// This is done late, when it is known what the writes in the loop can affect. All of that stays as it is.
class RepeatedStore : public MemoryLoop {
  PcodeOp *store;		///< The write
  PcodeOp *load;		///< The read, or null if memory is filled
  Varnode *count;		///< Number of rounds
  Varnode *target;		///< Where the first write goes
  Varnode *source;		///< Where the first read is from, or what memory is filled with
  int4 unit;			///< Number of bytes in each round
  vector<PcodeOp *> pointers;	///< MULTIEQUALs of the pointers
  PcodeOp *counter;		///< MULTIEQUAL of the counter
  vector<PcodeOp *> effects;	///< MULTIEQUALs of everything else that the writes can affect
  PcodeOp *call;		///< What the loop was replaced with
  vector<PcodeOp *> ends;	///< Compute the pointers after the loop
  bool findPointer(Varnode *vn,Varnode *&start);
  bool checkOps(void);
  static void gatherParts(Varnode *vn,vector<Varnode *> &parts,int4 depth);
  bool mayOverlap(void) const;
  bool findFill(void);
public:
  RepeatedStore(Funcdata &fd) : MemoryLoop(fd) {
    store = load = counter = call = (PcodeOp *)0;
    count = target = source = (Varnode *)0;
    unit = 0;
  }					///< Constructor
  bool match(BlockBasic *bl);		///< Is this block the body of such a loop
  void transform(void);			///< Replace the loop
  bool absorb(RepeatedStore &before);	///< Join with one that has done all but the last few bytes
};

/// \brief Finds the loops that look for the end of a string
class ActionStringLength : public Action {
public:
  ActionStringLength(const string &g) : Action(0,"stringlength",g) {}	///< Constructor
  virtual Action *clone(const ActionGroupList &grouplist) const {
    if (!grouplist.contains(getGroup())) return (Action *)0;
    return new ActionStringLength(getGroup());
  }
  virtual int4 apply(Funcdata &data);
};

/// \brief Finds the instructions that copy or fill memory by repeating themselves
class ActionRepeatedStore : public Action {
public:
  ActionRepeatedStore(const string &g) : Action(0,"repeatedstore",g) {}	///< Constructor
  virtual Action *clone(const ActionGroupList &grouplist) const {
    if (!grouplist.contains(getGroup())) return (Action *)0;
    return new ActionRepeatedStore(getGroup());
  }
  virtual int4 apply(Funcdata &data);
};

} // End namespace ghidra
#endif
