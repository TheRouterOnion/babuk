VS 2022 Community, Desktop C++ workload, v143, Win10 SDK 10.0

Stock source targets v142 (VS2019) - retarget before build

Config: Release / x64

Build order: Babyk -> builder -> Decryptor. Skip test (NTRU).



STOCK KEYS (public, from s.txt - fallbacks, builder overwrites them)

publ: 40C34854 712CE89F 4DCF055B 99FEC2D3 492D6F62 30CED267 44FF764C AE62F574

priv: 50AF44DF 9955D9C6 7BF9CCFE 41E5F3D5 EB23E8B1 00848797 54B496F5 7FFD3B60



ARTEFACTS

entry.cpp:30   NOTE\_FILE\_NAME

entry.cpp:122  VERSION\_MUTEX

entry.cpp:171  extension (.babyk)

entry.cpp:378  extension guard

Decryptor/entry.cpp:197  extension literal

curvpattern / notepattern / ransom\_note  - builder markers, do not rename blindly



BUILDER NEEDS (in windows\\builder, run from there)

e\_win.bin  <- Babyk.exe

d\_win.bin  <- Decryptor.exe

e\_nas\_x86.out d\_nas\_x86.out e\_nas\_arm.out d\_nas\_arm.out  <- copy from nas\\

e\_esxi.out d\_esxi.out  <- needs Linux build, patch builder to skip for now

note.txt  <- max 8192 bytes

