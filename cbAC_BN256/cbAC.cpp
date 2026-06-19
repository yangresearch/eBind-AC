#include <iostream>
#include <ctime>


#include "cbAC.h"
#include "Issuer.h"
#include "Holder.h"
#include "Card.h"
#include "Verifier.h"

int main() 
{
    cout<<"**************************" << endl;
    cout<<"**dimension  l = " << l_dimension << "\t**" <<endl;
    cout<<"**attributes I = " << I_attributes << "\t**" <<endl;
    cout<<"**attributes V = " << V_attributes << "\t**" <<endl;
    cout<<"**attributes H = " << H_attributes << "\t**" <<endl;
    cout<<"**attributes HH = " << HH_attributes << "\t**" <<endl;
    cout<<"**credential_show_times = " << n_credential_show_times << "\t**" <<endl;
    cout<<"**************************" << endl;
    //Setup

    PFC pfc(AES_SECURITY);
    time_t seed;
    time(&seed);
    irand((long)seed);
    G1 g1;
    pfc.random(g1);
    G2 g2;
    pfc.random(g2);
    G1 h[l_dimension_add_two];
    for(int i=0;i<l_dimension_add_two;i++) {
        pfc.random(h[i]);
    }

    Issuer i1(&pfc, &g1, &g2, h);
    i1.IKeyGen();

    Big uid;
    Big K;
    G1 Q;
    // i1.CKeyGen(&uid, &K, &Q);
    i1.IInit(&uid, &K, &Q);

    Card c1(&pfc, &g1, &g2, h, uid, K);

    Big a_H[H_attributes];
    for(int i=0;i<H_attributes;i++) {
        pfc.random(a_H[i]);
    }
    Big a_I[I_attributes];
    for(int i=0;i<I_attributes;i++) {
        pfc.random(a_I[i]);
    }

    Big m[l_dimension];
    for(int i=0;i<l_dimension;i++) {
        pfc.random(m[i]);
    }
    int I[I_attributes];
    int H[H_attributes];
    for(int i=0;i<I_attributes;i++) {
        I[i] = i;
    }
    for(int i=0;i<H_attributes;i++) {
        H[i] = i + I_attributes;
    }
    Holder h1(&pfc, &g1, &g2, h, uid, K, &Q);
    

    u_char n_I[lambda/8];
    u_char n_c[lambda/8];
    G1 B;
    join_card_pai_t join_card_pai;
    i1.Join_SendMsg1(n_I, lambda/8);

    c1.Join_RecvMsg1(n_I, lambda/8, n_c, lambda/8, &B, &join_card_pai);
    c1.Join_SendMsg2(n_c, lambda/8, &B, &join_card_pai);

    i1.Join_RecvMsg2(n_c, lambda/8, &B, &join_card_pai);
    i1.Join_SendMsg3(n_c, lambda/8, &B, &join_card_pai);

    ipk_t i1_ipk;
    i1.getIpk(&i1_ipk);
    G1 C;
    join_holder_pai_prime_t join_holder_pai_prime;
    h1.Join_RecvMsg3(n_I, lambda/8, n_c, lambda/8, 
        m, l_dimension, H, H_attributes, &C, &join_holder_pai_prime);
    
    h1.Join_SendMsg4(&C, H, H_attributes, &join_holder_pai_prime);
    
    Big e;
    Big s;
    G1 A;
    i1.Join_RecvMsg4(&C, 
        H, H_attributes, 
        I, I_attributes,
        n_I, lambda/8,
        &B, &Q, m, l_dimension,
        &join_card_pai,
        &join_holder_pai_prime,
        &e, &s, &A);

    i1.Join_SendMsg5(
        H, H_attributes, 
        I, I_attributes,
        &Q,
        m, l_dimension,
        &e, &s, &A);
    
    h1.Join_RecvMsg5(H, H_attributes, 
        I, I_attributes,
        &Q, &i1_ipk,
        m, l_dimension,
        &e, &s, &A, &C);

    
    /*
    Presentation
    */
    u_char n_h[lambda/8];
    h1.Presentation_SendMsg1(n_h, lambda/8);

    Verifier v1(&pfc, &g1, &g2, h);
    u_char n_v[lambda/8];
    v1.Presentation_RecvMsg1(n_h, lambda/8, n_v, lambda/8);
    v1.Presentation_SendMsg2(n_h, lambda/8, n_v, lambda/8);
    
    u_char Presentation_n_c[lambda/8];
    G1 Presentation_Card_B;
    join_card_pai_t Presentation_join_card_pai;
    c1.Presentation_RecvMsg2(
        n_h, lambda/8,
        n_v, lambda/8,
        Presentation_n_c, lambda/8,
        &Presentation_Card_B, &Presentation_join_card_pai
    );

    c1.Presentation_SendMsg3(
        Presentation_n_c, lambda/8,
        &Presentation_Card_B, &Presentation_join_card_pai
    );

    v1.Presentation_RecvMsg3(&Presentation_Card_B,  &Presentation_join_card_pai);
    int V[V_attributes];
    for(int i=0;i<V_attributes;i++) {
        int j = (i + 1 ) % l_dimension;
        V[i] = j;
    }
    v1.Presentation_SendMsg4(
        Presentation_n_c, lambda/8,
        n_v, lambda/8,
        V, V_attributes,
        m, l_dimension,
        &Presentation_Card_B
    );

    int List_BBZKP_index = 0;
    G1 A_prime;
    G1 A_bar;
    G1 d;
    Presentation_pai_prime_t Presentation_pai_prime;
    G1 Presentation_Holder_B;
    int HH[HH_attributes];

    h1.Presentation_RecvMsg4(
        n_h, lambda/8,
        Presentation_n_c, lambda/8,
        n_v, lambda/8,
        m, l_dimension,
        &Presentation_Card_B,
        V, V_attributes,
        HH, HH_attributes,
        &i1_ipk, 
        &A_prime, &A_bar, &d,
        &Presentation_pai_prime
    );

    h1.Presentation_SendMsg5(
        &A_prime, &A_bar,
        &d, 
        &Presentation_pai_prime);
    
    v1.Presentation_RecvMsg5(
        n_h, lambda/8,
        Presentation_n_c, lambda/8,
        n_v, lambda/8,
        V, V_attributes,
        HH, HH_attributes,
        m, l_dimension,
        &A_prime, &A_bar,
        &d, 
        &Presentation_pai_prime,
        &Presentation_Card_B,
        &Presentation_join_card_pai
    );  


    return 0;
}

