/* util.c - Implementation */
#include <stdio.h>
#include "util.h"

/* Convert hex string to big integer */
big hex2big(miracl *mip, const char *hex) {
    mip->IOBASE = 16;
    big x = mirvar(0);
    cinstr(x, (char*)hex);
    return x;
}

void PrintBig(big b)
{
    unsigned char buf[8196];
    memset(buf, 0x00, sizeof(buf));
    // int len = big_to_bytes(sizeof(buf), b, (char *)buf, FALSE);  //
    // int len = cotstr(b, (char *)buf);
    miracl *mip=get_mip();
    int len = cotstr(b,mip->IOBUFF);
    for (int i = 0; i < len; i++) {
        // printf("%02X", buf[i]);
        printf("%02X", mip->IOBUFF[i]);
    }
    printf("\n");
}

void PrintG1(const epoint *g1)
{
    big X=mirvar(0);
    big Y=mirvar(0);
    
    // pfc->add_to_hash(*A);
    epoint_get((epoint*)g1, X, Y);
    printf("[");
    PrintBig(X);
    printf(",");
    PrintBig(Y);
    printf("]\n");
    mirkill(X);
    // printf("debug mirkill(X);\n");
    mirkill(Y);
    // printf("debug mirkill(Y);\n");
}

/* Random big in [1, order-1] */
big RandBig(miracl *mip, big *CURVE_ORDER) {
    
    big r = mirvar(0);
    do {
        bigrand(*CURVE_ORDER, r);
    } while (mr_compare(r, mip->one) < 0);
    // PrintBig(r);
    return r;
}

epoint* RandG1(miracl *mip, epoint *BASE_POINT, big *CURVE_ORDER)
{
    big ri = RandBig(mip, CURVE_ORDER);
    big ONE = mirvar(1);
    // PrintBig(ri);
    epoint *g = epoint_init();


    // ecurve_mult(ri, BASE_POINT, g);

    while (!epoint_set(ri,ri, 1, g)) {
        add(ri, ONE, ri);
    }
    mirkill(ONE);

    mirkill(ri);
    return g;
}

int RandBig(miracl *mip, big *CURVE_ORDER, big *r) {
    
    do {
        bigrand(*CURVE_ORDER, *r);
    } while (mr_compare(*r, mip->one) < 0);
    // PrintBig(*r);
    return 0;
}

int RandEpoint(miracl *mip, epoint *BASE_POINT, big *CURVE_ORDER, epoint *g)
{
    big ri = mirvar(0);
    big ONE = mirvar(1);
    RandBig(mip, CURVE_ORDER, &ri);
    // PrintBig(ri);
    // PrintG1(BASE_POINT);
    // PrintG1(g);

    // ecurve_mult(ri, BASE_POINT, g);
    while (!epoint_set(ri,ri, 1, g)) {
        add(ri, ONE, ri);
    }
    mirkill(ONE);


    mirkill(ri);
    return 0;
}

big HashToBig(miracl *mip, big *CURVE_ORDER, const unsigned char *buf, int len) {
    big h = mirvar(1);
    for (int i = 0; i < len; i++) {
        big d = mirvar(buf[i]);
        // multiply(h, d, h);
        add(h, d, h);
        // big tmp = mirvar(0);
        divide(h, *CURVE_ORDER, *CURVE_ORDER);
        mirkill(d);
        // mirkill(tmp);
    }
#ifdef DEBUG_INFO
    printf("HashToBig: ");
    PrintBig(h);
#endif
    return h;
}