# cbAC: card-based anonymous credential

**Implementatin of the following research work:**

Julia Hesse, Nitin Singh, and Alessandro Sorniotti. How to bind anonymous credentials to humans. In USENIX
Security, pages 3047–3064, 2023.

- **Curve:** BN256 (support bilinear pairing) 

## build Dependencies

* OS: Ubuntu 20.04 LTS.
* make,gcc,g++,openssl
* Android NDK


# cbAC_bn256

## build dependencies
```sh
sudo apt install make gcc g++ libssl-dev
```

## build cbAC_bn256
```sh
cd cbAC_BN256
make clean
make miracl
make cbAC_bn256
```

## run cbAC_bn256
```sh
chmod +x cbAC_bn256
./cbAC_bn256
```


# cbAC_android

## build dependencies
```sh
sudo apt install make gcc g++
```
Download [Android NDK](https://developer.android.com/ndk/downloads), take android-ndk-r26d-linux.zip as an example.
```sh
unzip android-ndk-r26d-linux.zip -d ${HOME}/Android
cd ${HOME}/Android
mv android-ndk-r26d android-ndk
```
Build openssl with Android NDK
```sh
mkdir -p ${HOME}/eBind
cd ${HOME}/eBind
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

## build cbAC_android
```sh
cd cbAC_BN256
make clean
make miracl_ndk
make cbAC_android
```

## run cbAC_android
Install Termux from the Google Play Store.
Copy cbAC_android to Android device.
Start Termux in the Android device, and run the following command in Termux:
```sh
chmod +x cbAC_android
./cbAC_android
```
