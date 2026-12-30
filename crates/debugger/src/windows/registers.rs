//! The registers of a thread, which 32-bit programs have others of.

use windows_sys::Win32::{
    Foundation::HANDLE,
    System::Diagnostics::Debug::{
        CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_INTEGER_AMD64, CONTEXT_SEGMENTS_AMD64,
        GetThreadContext, SetThreadContext, WOW64_CONTEXT, WOW64_CONTEXT_CONTROL,
        WOW64_CONTEXT_INTEGER, WOW64_CONTEXT_SEGMENTS, Wow64GetThreadContext,
        Wow64SetThreadContext,
    },
};

const TRAP: u32 = 1 << 8;
const FLAGS: [(&str, u32); 9] = [
    ("OF", 11),
    ("DF", 10),
    ("IF", 9),
    ("TF", 8),
    ("SF", 7),
    ("ZF", 6),
    ("AF", 4),
    ("PF", 2),
    ("CF", 0),
];

/// Windows wants this at an address that is a multiple of 16.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct Aligned(pub CONTEXT);

// Only a few of these exist at a time, and never for long.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy)]
pub enum Registers {
    Wide(Aligned),
    Narrow(WOW64_CONTEXT),
}

/// Where the value of a register is.
enum Slot<'a> {
    Wide(&'a mut u64),
    Narrow(&'a mut u32),
}

macro_rules! slots {
    ($size:ident, $context:expr, $($name:literal $field:ident,)*) => {
        vec![$(($name, Slot::$size(&mut $context.$field)),)*]
    };
}

impl Registers {
    pub fn of(thread: HANDLE, bits: u8) -> std::io::Result<Self> {
        // SAFETY: these are plain numbers, for which zero is fine. The thread stands still.
        let (registers, done) = unsafe {
            if bits == 64 {
                let mut context = Aligned(std::mem::zeroed());
                context.0.ContextFlags =
                    CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64 | CONTEXT_SEGMENTS_AMD64;
                let done = GetThreadContext(thread, &mut context.0);
                (Self::Wide(context), done)
            } else {
                let mut context: WOW64_CONTEXT = std::mem::zeroed();
                context.ContextFlags =
                    WOW64_CONTEXT_CONTROL | WOW64_CONTEXT_INTEGER | WOW64_CONTEXT_SEGMENTS;
                let done = Wow64GetThreadContext(thread, &mut context);
                (Self::Narrow(context), done)
            }
        };
        if done == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(registers)
    }

    pub fn give(&self, thread: HANDLE) -> std::io::Result<()> {
        // SAFETY: what is written has been read from the same thread.
        let done = unsafe {
            match self {
                Self::Wide(context) => SetThreadContext(thread, &context.0),
                Self::Narrow(context) => Wow64SetThreadContext(thread, context),
            }
        };
        if done == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn instruction(&self) -> u64 {
        match self {
            Self::Wide(context) => context.0.Rip,
            Self::Narrow(context) => context.Eip.into(),
        }
    }

    pub fn set_instruction(&mut self, address: u64) {
        match self {
            Self::Wide(context) => context.0.Rip = address,
            Self::Narrow(context) => context.Eip = address as u32,
        }
    }

    pub fn stack(&self) -> u64 {
        match self {
            Self::Wide(context) => context.0.Rsp,
            Self::Narrow(context) => context.Esp.into(),
        }
    }

    pub fn frame(&self) -> u64 {
        match self {
            Self::Wide(context) => context.0.Rbp,
            Self::Narrow(context) => context.Ebp.into(),
        }
    }

    fn flag_bits(&mut self) -> &mut u32 {
        match self {
            Self::Wide(context) => &mut context.0.EFlags,
            Self::Narrow(context) => &mut context.EFlags,
        }
    }

    /// Has the processor stop again after one instruction.
    pub fn set_trap(&mut self, on: bool) {
        let bits = self.flag_bits();
        *bits = if on { *bits | TRAP } else { *bits & !TRAP };
    }

    pub fn flags(&self) -> Vec<(&'static str, bool)> {
        let mut copy = *self;
        let bits = *copy.flag_bits();
        FLAGS
            .iter()
            .map(|(name, bit)| (*name, bits >> bit & 1 != 0))
            .collect()
    }

    /// The registers in the order that they are shown in.
    fn slots(&mut self) -> Vec<(&'static str, Slot<'_>)> {
        match self {
            Self::Wide(Aligned(context)) => {
                let mut slots = slots!(
                    Wide, context, "RAX" Rax, "RBX" Rbx, "RCX" Rcx, "RDX" Rdx, "RSI" Rsi,
                    "RDI" Rdi, "RBP" Rbp, "RSP" Rsp, "RIP" Rip, "R8" R8, "R9" R9, "R10" R10,
                    "R11" R11, "R12" R12, "R13" R13, "R14" R14, "R15" R15,
                );
                slots.push(("EFL", Slot::Narrow(&mut context.EFlags)));
                slots
            }
            Self::Narrow(context) => slots!(
                Narrow, context, "EAX" Eax, "EBX" Ebx, "ECX" Ecx, "EDX" Edx, "ESI" Esi, "EDI" Edi,
                "EBP" Ebp, "ESP" Esp, "EIP" Eip, "EFL" EFlags,
            ),
        }
    }

    pub fn all(&self) -> Vec<(&'static str, u64)> {
        let mut copy = *self;
        let slots = copy.slots().into_iter();
        slots
            .map(|(name, slot)| match slot {
                Slot::Wide(value) => (name, *value),
                Slot::Narrow(value) => (name, u64::from(*value)),
            })
            .collect()
    }

    /// Changes a register or a flag. Returns whether there is one with this name.
    pub fn set(&mut self, wanted: &str, new: u64) -> bool {
        if let Some((_, bit)) = FLAGS.iter().find(|(name, _)| *name == wanted) {
            let bits = self.flag_bits();
            *bits = *bits & !(1 << bit) | u32::from(new != 0) << bit;
            return true;
        }
        let slot = self.slots().into_iter().find(|(name, _)| *name == wanted);
        match slot {
            Some((_, Slot::Wide(value))) => *value = new,
            Some((_, Slot::Narrow(value))) => *value = new as u32,
            None => return false,
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_can_be_read_and_changed_by_name() {
        // SAFETY: these are plain numbers, for which zero is fine.
        let empty = unsafe { std::mem::zeroed() };
        let mut registers = Registers::Wide(Aligned(empty));
        assert!(registers.set("R15", u64::MAX) && registers.set("RIP", 0x1234));
        assert!(!registers.set("EAX", 1));
        assert_eq!(registers.instruction(), 0x1234);
        assert!(registers.all().contains(&("R15", u64::MAX)));
        assert!(registers.set("ZF", 1) && registers.set("CF", 1) && registers.set("CF", 0));
        assert!(registers.flags().contains(&("ZF", true)));
        assert!(registers.all().contains(&("EFL", 0x40)));
        assert!(registers.flags().contains(&("CF", false)));
    }
}
