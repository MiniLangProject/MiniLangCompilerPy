# MiniLang 1.3.46

Windows executable callbacks now enter their own managed thread context
when invoked from a DLL and restore the interrupted context on return.
This prevents cross-runtime allocations and fixes a crash during thread
restart and garbage collection.

Rebuild the Windows executable along with its MiniLang libraries.
