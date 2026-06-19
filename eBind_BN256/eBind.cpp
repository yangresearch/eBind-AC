#include <iostream>
#include <ctime>


#include "eBind.h"
#include "Issuer.h"
#include "Holder.h"
#include "Card.h"
#include "Verifier.h"

int main() 
{

    cout<<"\n" << endl;
    cout<<"******************* eBind (BN256) *****************" << endl;
    cout<<"**credential_show_times = " << n_credential_show_times <<endl;
    cout<<"**************************************************" << endl;
    

    PFC pfc(AES_SECURITY);
    time_t seed;
    time(&seed);
    irand((long)seed);

    double time;
    double Join_Card_Time, Join_Holder_Time, Join_Issuer_Time;
    double Presentation_Card_Time, Presentation_Holder_Time, Presentation_Verifier_Time;
    double BBZKP_Issuer_Time, BBZKP_Holder_Time;


    double Total_Join_Card_Time, Total_Join_Holder_Time, Total_Join_Issuer_Time;
    double Total_Presentation_Card_Time, Total_Presentation_Holder_Time, Total_Presentation_Verifier_Time;
    double Total_BBZKP_Issuer_Time, Total_BBZKP_Holder_Time;


#ifdef DEBUG_INFO
    // test start
    cout<<"test start" << endl;
    Big r1;
    pfc.random(r1);
    cout<<"r1:"<<r1<<endl;
    r1.negate();
    cout<<"r1:"<<r1<<endl;
    cout<<"test end" << endl;

    // test end
#endif
    G1 g;
    pfc.random(g);
    G1 g1;
    pfc.random(g1);
    G1 h[l_dimension_add_two];
    for(int i=0;i<l_dimension_add_two;i++) {
        pfc.random(h[i]);
    }
    // for(int i=0;i<l_dimension_add_two;i++) {
    //    cout<< "h[" << i << "]:" << h[i].g << endl;
    // }

    Issuer i1(&pfc, &g, &g1, h);
    // for(int i=0;i<l_dimension_add_two;i++) {
    //     cout<< "i1.h[" << i << "]:" << i1.h[i].g << endl;
    //  }
    i1.IKeyGen();



    Big uid;
    Big K;
    G1 Q;
    i1.CKeyGen(&uid, &K, &Q);
    Card c1(&pfc, &g, &g1, h, uid, K);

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
    Holder h1(&pfc, &g, &g1, h, uid, K, &Q);
    // for(int i=0;i<l_dimension_add_two;i++) {
    //     cout<< "h1.h[" << i << "]:" << h1.h[i].g << endl;
    //  }
    h1.UKeyGen();

    Total_Join_Card_Time = 0;
    Total_Join_Holder_Time = 0;
    Total_Join_Issuer_Time = 0;

    Total_Presentation_Card_Time = 0;
    Total_Presentation_Holder_Time = 0;
    Total_Presentation_Verifier_Time = 0;

    Total_BBZKP_Issuer_Time = 0;
    Total_BBZKP_Holder_Time = 0;


    for (int i = 0; i < N; i++)
    {
        
    
        // cout<< "\n********* Test Time: " << i+1 << " ************************" << endl;

        // cout<< "\n--------- eBind: Join Phase ---------"<< endl;
        
        Join_Card_Time = 0;
        Join_Holder_Time = 0;
        Join_Issuer_Time = 0;    

        u_char n_I[lambda/8];
        u_char n_c[lambda/8];
        G1 B;
        join_card_pai_t join_card_pai;
        i1.Join_SendMsg1(n_I, lambda/8, time);

        c1.Join_RecvMsg1(n_I, lambda/8, n_c, lambda/8, &B, &join_card_pai, time);
        c1.Join_SendMsg2(n_c, lambda/8, &B, &join_card_pai);
        Join_Card_Time = Join_Card_Time + time;

        i1.Join_RecvMsg2(n_c, lambda/8, &B, &join_card_pai);
        i1.Join_SendMsg3(n_c, lambda/8, &B, &join_card_pai);

        ipk_t i1_ipk;
        i1.getIpk(&i1_ipk);
        G1 C;
        join_hold_pai_prime_t join_hold_pai_prime;
        h1.Join_RecvMsg3(n_I, lambda/8, n_c, lambda/8, &join_card_pai, &i1_ipk,
            m, l_dimension, H, H_attributes, &C, &join_hold_pai_prime, time);
        Join_Holder_Time = Join_Holder_Time + time;
        
        upk_t upk;
        h1.getUpk(&upk);
        h1.Join_SendMsg4(&upk, &C, H, H_attributes, &join_hold_pai_prime);
        
        join_hold_pai_tilde_t join_hold_pai_tilde;
        Big e;
        Big s;
        G1 A;
        i1.Join_RecvMsg4(&upk, &C, 
            H, H_attributes, 
            I, I_attributes,
            n_I, lambda/8,
            &B, &Q, m, l_dimension,
            &join_card_pai,
            &join_hold_pai_prime,
            &e, &s, &A, 
            &join_hold_pai_tilde, time);
        Join_Issuer_Time = Join_Issuer_Time + time;
        
        G1 phi;
        h1.Join_RecvMsg5(H, H_attributes, 
            I, I_attributes,
            &Q,
            &i1_ipk,
            m, l_dimension,
            &e, &s, &A, 
            &join_hold_pai_tilde, &phi, &C, time);
        Join_Holder_Time = Join_Holder_Time + time;

        
        // cout<< "Card   Time: "<< Join_Card_Time << " ms" << endl;
        // cout<< "Holder Time: "<< Join_Holder_Time << " ms" << endl;
        // cout<< "Issuer Time: "<< Join_Issuer_Time << " ms" << endl;

        Total_Join_Card_Time = Total_Join_Card_Time + Join_Card_Time;
        Total_Join_Holder_Time = Total_Join_Holder_Time + Join_Holder_Time;
        Total_Join_Issuer_Time = Total_Join_Issuer_Time + Join_Issuer_Time;
        

        // cout<< "\n--------- eBind: BBZKP Phase ---------"<< endl;

        BBZKP_Holder_Time = 0;
        BBZKP_Issuer_Time = 0;

        /*
        BBZKP
        */
        Big eta[n_credential_show_times];
        G1 A_prime[n_credential_show_times];
        G1 A_bar[n_credential_show_times];
        h1.BBZKP_step1(&A, &phi, eta, A_prime, A_bar, time);
        BBZKP_Holder_Time = BBZKP_Holder_Time + time;
        
        Big tau[n_credential_show_times];
        G1 Psi[n_credential_show_times];
        i1.BBZKP_step2(&A, tau, Psi, time);
        BBZKP_Issuer_Time = BBZKP_Issuer_Time + time;

        Big alpha[n_credential_show_times];
        Big beta[n_credential_show_times];
        Big e_prime[n_credential_show_times];
        Big e_hat[n_credential_show_times];
        h1.BBZKP_step3(alpha, beta, eta, A_prime, A_bar, 
            Psi, e_prime, e_hat, time);
        BBZKP_Holder_Time = BBZKP_Holder_Time + time;

        Big s_hat[n_credential_show_times];
        i1.BBZKP_step4(tau, e_hat, s_hat, time);
        BBZKP_Issuer_Time = BBZKP_Issuer_Time + time;

        Big s_prime[n_credential_show_times];
        
        h1.BBZKP_step5(s_prime, s_hat, alpha, A_prime,  A_bar, e_prime, eta, time);
        BBZKP_Holder_Time = BBZKP_Holder_Time + time;


        // cout<< "Holder Time: "<< BBZKP_Holder_Time << " ms" << endl;
        // cout<< "Issuer Time: "<< BBZKP_Issuer_Time << " ms" << endl;

        Total_BBZKP_Holder_Time = Total_BBZKP_Holder_Time + BBZKP_Holder_Time;
        Total_BBZKP_Issuer_Time = Total_BBZKP_Issuer_Time + BBZKP_Issuer_Time;        


        // cout<< "\n--------- eBind: Presentation Phase ---------"<< endl;

        Presentation_Card_Time = 0;
        Presentation_Holder_Time = 0;
        Presentation_Verifier_Time = 0;        

        /*
        Presentation
        */
        u_char n_h[lambda/8];
        h1.Presentation_SendMsg1(n_h, lambda/8, time);
        Presentation_Holder_Time = Presentation_Holder_Time + time;

        Verifier v1(&pfc, &g, &g1, h);
        u_char n_v[lambda/8];
        v1.Presentation_RecvMsg1(n_h, lambda/8, n_v, lambda/8, time);
        v1.Presentation_SendMsg2(n_h, lambda/8, n_v, lambda/8);
        Presentation_Verifier_Time = Presentation_Verifier_Time + time;
        
        int V[V_attributes];
        for(int i=0;i<V_attributes;i++) {
            int j = (i + 1 ) % l_dimension;
            V[i] = j;
        }

        u_char Presentation_n_c[lambda/8];
        G1 Presentation_B;
        join_card_pai_t Presentation_join_card_pai;
        c1.Presentation_RecvMsg2(
            n_h, lambda/8,
            n_v, lambda/8,
            Presentation_n_c, lambda/8,
            &Presentation_B, &Presentation_join_card_pai, time
        );
        Presentation_Card_Time = Presentation_Card_Time + time;

        c1.Presentation_SendMsg3(
            Presentation_n_c, lambda/8,
            &Presentation_B, &Presentation_join_card_pai
        );

        Big H0_B;
        v1.Presentation_RecvMsg3(&Presentation_B,  &H0_B,  &Presentation_join_card_pai, time);
        Presentation_Verifier_Time = Presentation_Verifier_Time + time;

        v1.Presentation_SendMsg4(
            Presentation_n_c, lambda/8,
            n_v, lambda/8,
            m, l_dimension,
            &H0_B);
        
        int List_BBZKP_index = 0;
        G1 d;
        Presentation_pai_prime_t Presentation_pai_prime;
        G1 Presentation_Holder_B;
        int HH[HH_attributes];
        h1.Presentation_RecvMsg4(
            n_h, lambda/8,
            Presentation_n_c, lambda/8,
            n_v, lambda/8,
            m, l_dimension,
            &Presentation_Holder_B,
            &H0_B,
            &Q,
            V, V_attributes,
            HH, HH_attributes,
            List_BBZKP_index,
            &i1_ipk, &d,
            &Presentation_pai_prime, time
        );
        Presentation_Holder_Time = Presentation_Holder_Time + time;

        h1.Presentation_SendMsg5(
            &(h1.List_BBZKP.A_prime[List_BBZKP_index]),
            &(h1.List_BBZKP.A_bar[List_BBZKP_index]),
            &d, 
            &Presentation_pai_prime);

        v1.Presentation_RecvMsg5(
            n_h, lambda/8,
            Presentation_n_c, lambda/8,
            n_v, lambda/8,
            V, V_attributes,
            HH, HH_attributes,
            m, l_dimension,
            &(h1.List_BBZKP.A_prime[List_BBZKP_index]),
            &(h1.List_BBZKP.A_bar[List_BBZKP_index]),
            &d, 
            &Presentation_pai_prime,
            &Presentation_Holder_B,
            &Presentation_join_card_pai,
            s_hat[List_BBZKP_index],
            alpha[List_BBZKP_index],
            e_prime[List_BBZKP_index],
            &i1_ipk, time
        );  
        Presentation_Verifier_Time = Presentation_Verifier_Time + time;

        // cout<< "Card     Time: "<< Presentation_Card_Time << " ms" << endl;
        // cout<< "Holder   Time: "<< Presentation_Holder_Time << " ms" << endl;
        // cout<< "Verifier Time: "<< Presentation_Verifier_Time << " ms\n" << endl;

        Total_Presentation_Card_Time = Total_Presentation_Card_Time + Presentation_Card_Time;
        Total_Presentation_Holder_Time = Total_Presentation_Holder_Time + Presentation_Holder_Time;
        Total_Presentation_Verifier_Time = Total_Presentation_Verifier_Time + Presentation_Verifier_Time;

        if (i == N-1)
        {   

    
            cout<< "\n********* Average Time for N = " << N << " ************************" << endl;

            // cout<< "*----- Join Phase (Average) ----*"<< endl;
            // cout<< "Card     Time: "<< Total_Join_Card_Time/N << " ms" << endl;
            // cout<< "Holder   Time: "<< Total_Join_Holder_Time/N << " ms" << endl;
            // cout<< "Verifier Time: "<< Total_Join_Issuer_Time/N << " ms\n" << endl;

            // cout<< "*----- Presentation Phase (Average) ----*"<< endl;
            // cout<< "Card     Time: "<< Total_Presentation_Card_Time/N << " ms" << endl;
            // cout<< "Holder   Time: "<< Total_Presentation_Holder_Time/N << " ms" << endl;
            // cout<< "Verifier Time: "<< Total_Presentation_Verifier_Time/N << " ms\n" << endl;

            cout<< "*----- BBZKP Phase (Average) ----*"<< endl;
            cout<< "Issuer Time: "<< Total_BBZKP_Issuer_Time/N << " ms" << endl;
            cout<< "Holder Time: "<< Total_BBZKP_Holder_Time/N << " ms\n" << endl;

        }
        
    }

    return 0;
}

