
#ifndef UTIL_H
#define UTIL_H

#include "miracl_lib/miracl.h"    /* Core MIRACL definitions */
#include "miracl_lib/big.h"      /* Big integers */
#include "miracl_lib/ecn.h"      /* ECC over prime fields */

big hex2big(miracl *mip, const char *hex);
void PrintG1(const epoint *g1);
void PrintBig(big b);
big RandBig(miracl *mip, big *CURVE_ORDER);
epoint* RandG1(miracl *mip, epoint *BASE_POINT, big *CURVE_ORDER);
big HashToBig(miracl *mip, big *CURVE_ORDER, const unsigned char *buf, int len);
int RandBig(miracl *mip, big *CURVE_ORDER, big *r);
int RandEpoint(miracl *mip, epoint *BASE_POINT, big *CURVE_ORDER, epoint *g);

#endif /* UTIL_H */