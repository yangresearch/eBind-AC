#ifndef CARD_P256_H
#define CARD_P256_H

#include "P256_eBind.h"
#include "unistd.h"


class P256_Card
{
// private:
public:
    miracl *mip;
    epoint *g;
    epoint *g1;
    epoint **h;
    big uid;
    big K;
    big CURVE_ORDER;
    
public:
    P256_Card(miracl *m, epoint *g, epoint *g1, epoint **h, 
        big *uid, big *K, big *CURVE_ORDER);
    ~P256_Card();
    int Join_RecvMsg1(u_char *n_I, int n_I_size, 
        u_char *n_c, int n_c_size,
        epoint *B, 
        join_card_pai_t *pai,
        double &time);
    int Join_SendMsg2(u_char *n_c, int n_c_size,
        epoint *B, 
        join_card_pai_t *pai);


    int Presentation_RecvMsg2(u_char *n_h, int n_h_size,
        u_char *n_v, int n_v_size,
        u_char *n_c, int n_c_size,
        epoint *B, 
        join_card_pai_t *pai,
        double &time);

    int Presentation_SendMsg3(
        u_char *n_c, int n_c_size,
        epoint *B, 
        join_card_pai_t *pai
    );
};

#endif  //CARD_P256_H