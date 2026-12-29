// Part of rustGhidra, under the Apache License 2.0.
/// \file memory.cc
/// \brief Memory management for the many small objects the decompiler consists of
///
/// A large function takes millions of PcodeOps, Varnodes and container nodes. Getting each of them from the general
/// purpose allocator, which is thread-safe and handles all sizes, takes a good part of the time. The decompiler has
/// a single thread, so this can be simple. Small objects of the same size share a block, and all blocks are in one
/// reserved range of addresses, so that it is easy to tell what belongs here. The memory of empty blocks is given back.
#include <cstdlib>
#include <cstdint>
#include <new>

#if defined(_WIN64) || (defined(__linux__) && defined(__LP64__))

#ifdef _WIN64
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#else
#include <sys/mman.h>
#endif

namespace {

const size_t reservedSize = ((size_t)1) << 38;	// Only addresses. Memory is taken block by block
const size_t blockSize = ((size_t)1) << 18;
const size_t keptSize = ((size_t)1) << 14;	// Start of a block that is never given back
const size_t maxSmall = 512;
const size_t numClasses = maxSmall / 16 + 1;
const size_t maxSpare = 64;			// Number of empty blocks that keep their memory

struct FreeObject {
  FreeObject *next;
};

struct Block {
  Block *next;			// Neighbors in the list of blocks that have room, or the next empty block
  Block *prev;
  FreeObject *free;		// Objects that have been returned
  char *unused;			// Start of the part that has not been used yet
  char *end;			// End of the last object that fits
  size_t objectSize;
  size_t numUsed;
  size_t isListed;		// Is this in the list of blocks that have room
};

// All of this is zero before the first constructor runs
char *base;			// Start of the blocks
char *top;			// End of the blocks taken so far
char *limit;			// End of the reserved range
bool isPrepared;
Block *withRoom[numClasses];	// Blocks that have room, for each size. The first one is in use
Block *spare;			// Empty blocks that still have memory
size_t numSpare;
Block *released;		// Empty blocks that only have memory at the start

/// Reserve the range of addresses. If this isn't possible, everything is left to the general purpose allocator.
void prepare(void)

{
  isPrepared = true;
#ifdef _WIN64
  void *res = VirtualAlloc(0,reservedSize,MEM_RESERVE,PAGE_READWRITE);
#else
  void *res = mmap(0,reservedSize,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE,-1,0);
  if (res == MAP_FAILED)
    res = 0;
#endif
  if (res == 0) return;
  base = (char *)(((uintptr_t)res + blockSize - 1) & ~(uintptr_t)(blockSize - 1));
  top = base;
  limit = (char *)res + reservedSize;
}

bool takeMemory(void *ptr,size_t size)

{
#ifdef _WIN64
  return VirtualAlloc(ptr,size,MEM_COMMIT,PAGE_READWRITE) != 0;
#else
  return true;			// Happens on first use
#endif
}

void giveBack(void *ptr,size_t size)

{
#ifdef _WIN64
  VirtualFree(ptr,size,MEM_DECOMMIT);
#else
  madvise(ptr,size,MADV_DONTNEED);
#endif
}

/// Get an empty block and make it the one in use for the given size
Block *newBlock(size_t index)

{
  Block *block;
  if (spare != 0) {
    block = spare;
    spare = block->next;
    numSpare -= 1;
  }
  else if (released != 0) {
    block = released;
    if (!takeMemory((char *)block + keptSize,blockSize - keptSize)) return 0;
    released = block->next;
  }
  else {
    if (!isPrepared)
      prepare();
    if ((size_t)(limit - top) < blockSize) return 0;
    if (!takeMemory(top,blockSize)) return 0;
    block = (Block *)top;
    top += blockSize;
  }
  size_t size = index * 16;
  char *start = (char *)block + ((sizeof(Block) + 15) & ~(size_t)15);
  block->free = 0;
  block->unused = start;
  block->end = start + ((char *)block + blockSize - start) / size * size;
  block->objectSize = size;
  block->numUsed = 0;
  block->isListed = 1;
  block->prev = 0;
  block->next = withRoom[index];
  if (block->next != 0)
    block->next->prev = block;
  withRoom[index] = block;
  return block;
}

void *takeObject(size_t size)

{
  if (size <= maxSmall) {
    size_t index = (size == 0) ? 1 : (size + 15) / 16;
    for(;;) {
      Block *block = withRoom[index];
      if (block == 0) {
	block = newBlock(index);
	if (block == 0) break;
      }
      FreeObject *object = block->free;
      if (object != 0) {
	block->free = object->next;
	block->numUsed += 1;
	return object;
      }
      if (block->unused != block->end) {
	void *res = block->unused;
	block->unused += block->objectSize;
	block->numUsed += 1;
	return res;
      }
      withRoom[index] = block->next;	// This one is full
      if (block->next != 0)
	block->next->prev = 0;
      block->isListed = 0;
    }
  }
  return malloc(size == 0 ? 1 : size);
}

void returnObject(void *ptr)

{
  if ((char *)ptr < base || (char *)ptr >= top) {
    free(ptr);
    return;
  }
  Block *block = (Block *)((uintptr_t)ptr & ~(uintptr_t)(blockSize - 1));
  FreeObject *object = (FreeObject *)ptr;
  object->next = block->free;
  block->free = object;
  block->numUsed -= 1;
  size_t index = block->objectSize / 16;
  Block *first = withRoom[index];
  if (block->isListed == 0) {
    block->isListed = 1;
    if (first == 0) {
      block->next = 0;
      block->prev = 0;
      withRoom[index] = block;
      return;
    }
    block->next = first->next;		// Keep using the first one
    block->prev = first;
    if (block->next != 0)
      block->next->prev = block;
    first->next = block;
  }
  if (block->numUsed != 0 || block == first) return;
  block->prev->next = block->next;
  if (block->next != 0)
    block->next->prev = block->prev;
  if (numSpare < maxSpare) {
    block->next = spare;
    spare = block;
    numSpare += 1;
  }
  else {
    giveBack((char *)block + keptSize,blockSize - keptSize);
    block->next = released;
    released = block;
  }
}

}

void *operator new(size_t size)

{
  void *res = takeObject(size);
  if (res == 0)
    throw std::bad_alloc();
  return res;
}

void *operator new[](size_t size)

{
  void *res = takeObject(size);
  if (res == 0)
    throw std::bad_alloc();
  return res;
}

void *operator new(size_t size,const std::nothrow_t &) noexcept { return takeObject(size); }
void *operator new[](size_t size,const std::nothrow_t &) noexcept { return takeObject(size); }
void operator delete(void *ptr) noexcept { returnObject(ptr); }
void operator delete[](void *ptr) noexcept { returnObject(ptr); }
void operator delete(void *ptr,const std::nothrow_t &) noexcept { returnObject(ptr); }
void operator delete[](void *ptr,const std::nothrow_t &) noexcept { returnObject(ptr); }
void operator delete(void *ptr,size_t) noexcept { returnObject(ptr); }
void operator delete[](void *ptr,size_t) noexcept { returnObject(ptr); }

#endif
