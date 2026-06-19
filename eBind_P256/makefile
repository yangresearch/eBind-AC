export LD_LIBRARY_PATH=./miracl_lib/

export ANDROID_NDK=${HOME}/Android/android-ndk
export NDK=${HOME}/Android/android-ndk
export TOOLCHAIN=${NDK}/toolchains/llvm/prebuilt/linux-x86_64/bin
export CC=${TOOLCHAIN}/aarch64-linux-android21-clang
export CXX=${TOOLCHAIN}/aarch64-linux-android21-clang++
export AR=${TOOLCHAIN}/llvm-ar
export OPENSSL_NDK=${HOME}/eBind/openssl/output

.PHONY:all
all:P256_eBind P256_eBind_android

miracl:
	cd miracl_lib && bash linux64_cpp

miracl_ndk:
	cd miracl_lib && bash linux64_cpp_ndk

P256_eBind:P256_eBind.cpp P256_eBind.h P256_Issuer.cpp P256_Holder.cpp P256_Card.cpp P256_Verifier.cpp util.cpp aesccm/aesccm.cpp
	g++ -m64 -o $@ $^ -g  miracl_lib/miracl.a  -lssl  -lcrypto

P256_eBind_android:P256_eBind.cpp P256_Issuer.cpp P256_Holder.cpp P256_Card.cpp P256_Verifier.cpp util.cpp aesccm/aesccm.cpp
	${CXX} -m64 -o $@ $^ -g  miracl_lib/miracl.a \
	-static-libstdc++ -static-libgcc \
	-I${OPENSSL_NDK}/include \
	${OPENSSL_NDK}/lib/libssl.a \
	${OPENSSL_NDK}/lib/libcrypto.a

%.o: %.cpp
	g++ -m64 -c $< -o $@

.PHONY:clean
clean:
	rm -fr P256_eBind P256_eBind_android miracl_lib/miracl.a 

	