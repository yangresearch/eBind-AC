#ifndef CARD_H
#define CARD_H

#include "eBind.h"
#include "unistd.h"


class Card
{
// private:
public:
    PFC *pfc;
    G1 *g;
    G1 *g1;
    G1 *h;
    Big uid;
    Big K;
    
public:
    Card(PFC *p, G1 *g, G1 *g1, G1 *h, Big uid, Big K);
    ~Card();
    int Join_RecvMsg1(u_char *n_I, int n_I_size, 
        u_char *n_c, int n_c_size,
        G1 *B, 
        join_card_pai_t *pai, double &time);
    int Join_SendMsg2(u_char *n_c, int n_c_size,
        G1 *B, 
        join_card_pai_t *pai);


    int Presentation_RecvMsg2(u_char *n_h, int n_h_size,
        u_char *n_v, int n_v_size,
        u_char *n_c, int n_c_size,
        G1 *B, 
        join_card_pai_t *pai, double &time
    );

    int Presentation_SendMsg3(
        u_char *n_c, int n_c_size,
        G1 *B, 
        join_card_pai_t *pai
    );
};

#endif