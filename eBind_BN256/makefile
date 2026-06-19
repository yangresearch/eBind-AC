export LD_LIBRARY_PATH=./miracl_lib/

export ANDROID_NDK=${HOME}/Android/android-ndk
export NDK=${HOME}/Android/android-ndk
export TOOLCHAIN=${NDK}/toolchains/llvm/prebuilt/linux-x86_64/bin
export CC=${TOOLCHAIN}/aarch64-linux-android21-clang
export CXX=${TOOLCHAIN}/aarch64-linux-android21-clang++
export AR=${TOOLCHAIN}/llvm-ar
export OPENSSL_NDK=${HOME}/eBind/openssl/output

.PHONY:all
all:eBind_bn256 eBind_android

miracl:
	cd miracl_lib && bash linux64_cpp

miracl_ndk:
	cd miracl_lib && bash linux64_cpp_ndk


BN256_CPP = miracl_lib/bn_pair.cpp miracl_lib/zzn12a.cpp miracl_lib/ecn2.cpp miracl_lib/zzn4.cpp miracl_lib/zzn2.cpp miracl_lib/big.cpp miracl_lib/zzn.cpp miracl_lib/ecn.cpp
BN256_OBJ = miracl_lib/bn_pair.o miracl_lib/zzn12a.o miracl_lib/ecn2.o miracl_lib/zzn4.o miracl_lib/zzn2.o miracl_lib/big.o miracl_lib/zzn.o miracl_lib/ecn.o
BN256_FLAG = -DMR_PAIRING_BN -DAES_SECURITY=128

eBind_bn256:eBind.cpp eBind.h Issuer.cpp Holder.cpp Card.cpp Verifier.cpp aesccm/aesccm.cpp ${BN256_OBJ}
	g++ -m64 -o $@ $^ -g  miracl_lib/miracl.a ${BN256_FLAG} -lssl  -lcrypto

eBind_android:eBind.cpp Issuer.cpp Holder.cpp Card.cpp Verifier.cpp aesccm/aesccm.cpp ${BN256_OBJ}
	${CXX} -m64 -o $@ $^ -g  miracl_lib/miracl.a ${BN256_FLAG} \
	-static-libstdc++ -static-libgcc \
	-I${OPENSSL_NDK}/include \
	${OPENSSL_NDK}/lib/libssl.a \
	${OPENSSL_NDK}/lib/libcrypto.a

%.o: %.cpp
	g++ -m64 -c $< -o $@

.PHONY:clean
clean:
	rm -fr eBind_bn256 eBind_android miracl_lib/miracl.a ${BN256_OBJ} 

	