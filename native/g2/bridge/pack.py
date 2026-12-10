from pathlib import Path
import hashlib,struct,subprocess,sys
pe=Path(sys.argv[1]);elf=Path(sys.argv[2]);nm=subprocess.check_output(['llvm-nm','--defined-only','-P',elf],text=True)
syms={x[0]:int(x[2],16) for line in nm.splitlines() if len(x:=line.split())>=3}
if any('runRef' in name or name.startswith('a64.') for name in syms):raise ValueError('native ISA implementation must not be linked')
b=bytearray(pe.read_bytes());desc=b.index(b'CHRXG1\0\0');at=desc+80
assert b[at:at+32]==bytes(32) and b[desc+48:desc+80]==hashlib.sha256(elf.read_bytes()).digest()
timer_sym=syms.get('wasm_timer_expiry',syms.get('chrix_fallback_timer_expiry'))
assert timer_sym is not None,'missing timer expiry symbol'
struct.pack_into('<QQQQ',b,at,0x3247505543505543,syms['g2_yield_hook'],syms['empty_zero_page']-syms['chrix_image_start'],timer_sym);pe.write_bytes(b)
