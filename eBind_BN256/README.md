# eBind: Privacy-Enhanced and eIDAS 2.0-Compliant Binding of Anonymous Credentials to Humans

Welcome to the official repository for **eBind**, a privacy-preserving anonymous credential (AC) system that enforces cryptographic holder–smartcard binding within a pairing-free framework. eBind is designed to be **eIDAS 2.0–compliant**, lightweight, and deployable on real-world secure hardware, including commercial JavaCards.

## Key Features

- **Cryptographic Holder–Device Binding:** Enforces joint participation of the holder and a tamper-resistant smartcard during both credential issuance and presentation.

- **Pairing-Free Design:** Avoids the use of expensive bilinear pairings while preserving the full expressiveness of BBS+-style credentials.

- **Smartcard Compatibility:** Implemented and benchmarked on NXP JCOP cards (JCOP 4.5).

- **BBZKP Protocol:** A novel batch blind zero-knowledge proof protocol for unlinkable, multi-session use of credentials.

- **Selective Disclosure & Blind Issuance:** Supports privacy-preserving presentation of attributes with standard AC capabilities.

- **Curve:** BN256 (support bilinear pairing) 

## build Dependencies

* OS: Ubuntu 20.04 LTS.
* make,gcc,g++,openssl
* Android NDK


# eBind_bn256

## build dependencies
```sh
sudo apt inatll make gcc g++ libssl-dev
```

## build eBind_bn256
```sh
cd eBind_BN256
make clean
make miracl
make eBind_bn256
```

## run eBind_bn256
```sh
chmod +x eBind_bn256
./eBind_bn256
```


# eBind_android

## build dependencies
```sh
sudo apt install make gcc g++
```
Download [Android NDK](https://developer.android.com/ndk/downloads), take android-ndk-r26d-linux.zip as an example
```sh
unzip Take android-ndk-r26d-linux.zip as an example -d ${HOME}/Android
cd ${HOME}/Android
mv android-ndk-r26d android-ndk
```
Build openssl with Android NDK
```sh
git clone https://github.com/openssl/openssl.git
cd openssl
git checkout OpenSSL_1_1_1-stable
export NDK=${HOME}/Android/android-ndk
export TOOLCHAIN=${NDK}/toolchains/llvm/prebuilt/linux-x86_64/bin
export ANDROID_NDK_HOME=$NDK
export PATH=$TOOLCHAIN:$PATH
./Configure android-arm64 no-shared no-asm --prefix=$PWD/output --openssldir=$PWD/output
make CC=$TOOLCHAIN/aarch64-linux-android21-clang -j$(nproc)
make install_sw
```

## build eBind_android
```sh
cd eBind_BN256
make clean
make miracl_ndk
make eBind_android
```

## run P256_eBind_android
Install Termux from the Google Play Store.
Copy eBind_android to Android device.
Start Termux in the Android device, and run the following command in Termux:
```sh
chmod +x eBind_android
./eBind_android
```
