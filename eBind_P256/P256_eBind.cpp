#include <iostream>
#include <ctime>


#include "P256_eBind.h"
#include "P256_Issuer.h"
#include "P256_Holder.h"
#include "P256_Card.h"
#include "P256_Verifier.h"

/* Initialize P-256 curve and global base point */
void InitCurve(miracl *mip, big *CURVE_ORDER) {
#ifdef DEBUG_INFO
    printf("InitCurve start\n");
    clock_t t0 = clock();
#endif
    mip->IOBASE = 16;
    /* Curve parameters from FIPS 186-4 */
    big p  = hex2big(mip, "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF");
    big a  = hex2big(mip, "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC");
    big b  = hex2big(mip, "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B");
    /* Base point coordinates */
    big GX = hex2big(mip, "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296");
    big GY = hex2big(mip, "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5");
    /* Initialize curve: y^2 = x^3 + a x + b (mod p) */
    ecurve_init(a, b, p, MR_PROJECTIVE);
    /* Obtain group order */
    
    cinstr(*CURVE_ORDER,
       (char *)"FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");
    /* Clean up temporaries */
    mirkill(p); mirkill(a); mirkill(b);mirkill(GX); mirkill(GY);
#ifdef DEBUG_INFO
    printf("InitCurve: %.2f ms\n", 1000.0*(clock()-t0)/CLOCKS_PER_SEC);
    printf("InitCurve end\n");
#endif
}

void SetCurveBasePoint(miracl *mip, epoint *BASE_POINT) {
#ifdef DEBUG_INFO
    printf("SetCurveBasePoint start\n");
#endif
    mip->IOBASE = 16;
    /* Base point coordinates */
    big GX = hex2big(mip, "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296");
    big GY = hex2big(mip, "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5");
    epoint_set(GX, GY, 1, BASE_POINT);
    /* Clean up temporaries */
    mirkill(GX); mirkill(GY);
}

int main() 
{
    cout<<"\n" << endl;
    cout<<"*************** eBind (P-256) *********************" << endl;
    cout<<"** Attribute dimension:            l = " << l_dimension  <<endl;
    cout<<"** Number of issuer attributes:    I = " << I_attributes <<endl;
    cout<<"** Number of holder attributes:    H = " << H_attributes <<endl;
    cout<<"** Number of disclosed attributes: V = " << V_attributes <<endl;
    cout<<"** Number of hidden attributes:    H\u0303 = " << HH_attributes <<endl;
    cout<<"** Credential show times:          n\u0304 = " << n_credential_show_times  <<endl;
    cout<<"**************************************************" << endl;
    
    miracl *mip = mirsys(100,0);
    big    CURVE_ORDER = mirvar(0);
    srand(time(NULL));
    InitCurve(mip, &CURVE_ORDER);
    epoint *BASE_POINT = epoint_init();
    SetCurveBasePoint(mip, BASE_POINT);

    double time;
    double Join_Card_Time, Join_Holder_Time, Join_Issuer_Time;
    double Presentation_Card_Time, Presentation_Holder_Time, Presentation_Verifier_Time;
    double BBZKP_Holder_Time, BBZKP_Issuer_Time;


    double Total_Join_Card_Time, Total_Join_Holder_Time, Total_Join_Issuer_Time;
    double Total_Presentation_Card_Time, Total_Presentation_Holder_Time, Total_Presentation_Verifier_Time;
    double Total_BBZKP_Issuer_Time, Total_BBZKP_Holder_Time;

    //Setup

    // PFC pfc(AES_SECURITY);
    // time_t seed;
    // time(&seed);
    // irand((long)seed);

    // G1 g;
    // pfc.random(g);
    epoint *g = epoint_init();
    // g = RandG1(mip, BASE_POINT, &CURVE_ORDER);
    // PrintG1(BASE_POINT);
    // PrintG1(g);
    RandEpoint(mip, BASE_POINT, &CURVE_ORDER, g);

    // G1 g1;
    // pfc.random(g1);
    epoint *g1;
    g1 = RandG1(mip, BASE_POINT, &CURVE_ORDER);
    
    // G1 h[l_dimension_add_two];
    epoint *h[l_dimension_add_two];
    for(int i=0;i<l_dimension_add_two;i++) {
        // pfc.random(h[i]);
        h[i] = RandG1(mip, BASE_POINT, &CURVE_ORDER);
#ifdef DEBUG_INFO
        printf("h[%d] is:", i);
        PrintG1(h[i]);
#endif
    }
    // for(int i=0;i<l_dimension_add_two;i++) {
    //    cout<< "h[" << i << "]:" << h[i].g << endl;
    // }

    P256_Issuer i1(mip, g, g1, h, &CURVE_ORDER);
    // for(int i=0;i<l_dimension_add_two;i++) {
    //     cout<< "i1.h[" << i << "]:" << i1.h[i].g << endl;
    //  }
    i1.IKeyGen();



    // Big uid;
    // Big K;
    // G1 Q;
    big uid = mirvar(0);
    big K = mirvar(0);
    epoint *Q = epoint_init();
    i1.CKeyGen(&uid, &K, Q);
    // P256_Card c1(&pfc, &g, &g1, h, uid, K);
    P256_Card c1(mip, g, g1, h, &uid, &K, &CURVE_ORDER);

    // Big a_H[H_attributes];
    // for(int i=0;i<H_attributes;i++) {
    //     pfc.random(a_H[i]);
    // }
    // Big a_I[I_attributes];
    // for(int i=0;i<I_attributes;i++) {
    //     pfc.random(a_I[i]);
    // }
    big a_H[H_attributes];
    for(int i=0;i<H_attributes;i++) {
        a_H[i] = mirvar(0);
        a_H[i] = RandBig(mip, &CURVE_ORDER);
    }
    big a_I[I_attributes];
    for(int i=0;i<I_attributes;i++) {
        a_I[i] = mirvar(0);
        a_I[i] = RandBig(mip, &CURVE_ORDER);
    }

    // Big m[l_dimension];
    // for(int i=0;i<l_dimension;i++) {
    //     pfc.random(m[i]);
    // }
    big m[l_dimension];
    for(int i=0;i<l_dimension;i++) {
        m[i] = mirvar(0);
        m[i] = RandBig(mip, &CURVE_ORDER);
#ifdef DEBUG_INFO
        printf("m[%d] is:", i);
        PrintBig(m[i]);
#endif
    }
    

    int I[I_attributes];
    int H[H_attributes];
    for(int i=0;i<I_attributes;i++) {
        I[i] = i;
    }
    for(int i=0;i<H_attributes;i++) {
        H[i] = i + I_attributes;
    }

#ifdef DEBUG_INFO
    printf("I:");
    for(int i=0;i<I_attributes;i++) {
        printf("%d ", I[i]);
    }
    printf("\n");
    printf("H:");
    for(int i=0;i<H_attributes;i++) {
        printf("%d ", H[i]);
    }
    printf("\n");
#endif

    // Holder h1(&pfc, &g, &g1, h, uid, K, &Q);
    P256_Holder h1(mip, g, g1, h, &uid, &K, Q, &CURVE_ORDER);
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
        // G1 B;
        epoint *B = epoint_init();
        join_card_pai_t join_card_pai;
        i1.Join_SendMsg1(n_I, lambda/8, time);
        Join_Issuer_Time = Join_Issuer_Time + time;

        c1.Join_RecvMsg1(n_I, lambda/8, n_c, lambda/8, B, &join_card_pai, time);
        c1.Join_SendMsg2(n_c, lambda/8, B, &join_card_pai);
        Join_Card_Time = Join_Card_Time + time;

        i1.Join_RecvMsg2(n_c, lambda/8, B, &join_card_pai);
        i1.Join_SendMsg3(n_c, lambda/8, B, &join_card_pai);

        ipk_t i1_ipk;
        i1.getIpk(&i1_ipk);
        // G1 C;
        epoint *C = epoint_init();
        join_hold_pai_prime_t join_hold_pai_prime;
        h1.Join_RecvMsg3(n_I, lambda/8, n_c, lambda/8, &join_card_pai, &i1_ipk,
            m, l_dimension, H, H_attributes, C, &join_hold_pai_prime, time);
        Join_Holder_Time = Join_Holder_Time + time;
        
        upk_t upk;
        h1.getUpk(&upk);
        h1.Join_SendMsg4(&upk, C, H, H_attributes, &join_hold_pai_prime);
        
        join_hold_pai_tilde_t join_hold_pai_tilde;
        // Big e;
        // Big s;
        // G1 A;
        big e = mirvar(0);
        big s = mirvar(0);
        epoint *A = epoint_init();
        i1.Join_RecvMsg4(&upk, C, 
            H, H_attributes, 
            I, I_attributes,
            n_I, lambda/8,
            B, Q, m, l_dimension,
            &join_card_pai,
            &join_hold_pai_prime,
            &e, &s, A, 
            &join_hold_pai_tilde, time);    
        Join_Issuer_Time = Join_Issuer_Time + time;
        
        // G1 phi;
        epoint *phi = epoint_init();
        h1.Join_RecvMsg5(H, H_attributes, 
            I, I_attributes,
            Q,
            &i1_ipk,
            m, l_dimension,
            &e, &s, A, 
            &join_hold_pai_tilde, phi, C, time);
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
        // Big eta[n_credential_show_times];
        // G1 A_prime[n_credential_show_times];
        // G1 A_bar[n_credential_show_times];
        big eta[n_credential_show_times];
        epoint *A_prime[n_credential_show_times];
        epoint * A_bar[n_credential_show_times];
        for(int i=0;i<n_credential_show_times;i++){
            eta[i] = mirvar(0);
            A_prime[i] = epoint_init();
            A_bar[i] = epoint_init();
        }
        h1.BBZKP_step1(A, phi, eta, A_prime, A_bar, time);
        BBZKP_Holder_Time = BBZKP_Holder_Time + time;
        
        // Big tau[n_credential_show_times];
        // G1 Psi[n_credential_show_times];
        big tau[n_credential_show_times];
        epoint *Psi[n_credential_show_times];
        for(int i=0;i<n_credential_show_times;i++){
            tau[i] = mirvar(0);
            Psi[i] = epoint_init();
        }
        i1.BBZKP_step2(A, tau, Psi, time);
        BBZKP_Issuer_Time = BBZKP_Issuer_Time + time;

        // Big alpha[n_credential_show_times];
        // Big beta[n_credential_show_times];
        // Big e_prime[n_credential_show_times];
        // Big e_hat[n_credential_show_times];
        big alpha[n_credential_show_times];
        big beta[n_credential_show_times];
        big e_prime[n_credential_show_times];
        big e_hat[n_credential_show_times];
        for(int i=0;i<n_credential_show_times;i++){
            alpha[i] = mirvar(0);
            beta[i] = mirvar(0);
            e_prime[i] = mirvar(0);
            e_hat[i] = mirvar(0);
        }
        h1.BBZKP_step3(alpha, beta, eta, A_prime, A_bar, 
            Psi, e_prime, e_hat, time);
        BBZKP_Holder_Time = BBZKP_Holder_Time + time;

        // Big s_hat[n_credential_show_times];
        big s_hat[n_credential_show_times];
        for(int i=0;i<n_credential_show_times;i++){
            s_hat[i] = mirvar(0);
        }
        i1.BBZKP_step4(tau, e_hat, s_hat, time);
        BBZKP_Issuer_Time = BBZKP_Issuer_Time + time;

        // Big s_prime[n_credential_show_times];
        big s_prime[n_credential_show_times];
        for(int i=0;i<n_credential_show_times;i++){
            s_prime[i] = mirvar(0);
        }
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

        // Verifier v1(&pfc, &g, &g1, h);
        P256_Verifier v1(mip, g, g1, h, &CURVE_ORDER);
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
        // G1 Presentation_B;
        epoint *Presentation_B = epoint_init();
        join_card_pai_t Presentation_join_card_pai;
        c1.Presentation_RecvMsg2(
            n_h, lambda/8,
            n_v, lambda/8,
            Presentation_n_c, lambda/8,
            Presentation_B, &Presentation_join_card_pai, time
        );
        Presentation_Card_Time = Presentation_Card_Time + time;

        c1.Presentation_SendMsg3(
            Presentation_n_c, lambda/8,
            Presentation_B, &Presentation_join_card_pai
        );

        // Big H0_B;
        big H0_B =  mirvar(0);
        v1.Presentation_RecvMsg3(Presentation_B,  &H0_B,  &Presentation_join_card_pai, time);
        Presentation_Verifier_Time = Presentation_Verifier_Time + time;

        v1.Presentation_SendMsg4(
            Presentation_n_c, lambda/8,
            n_v, lambda/8,
            m, l_dimension,
            &H0_B);
        
        int List_BBZKP_index = 0;
        // G1 d;
        epoint *d = epoint_init();
        Presentation_pai_prime_t Presentation_pai_prime;
        // G1 Presentation_Holder_B;
        epoint *Presentation_Holder_B = epoint_init();
        int HH[HH_attributes];
        h1.Presentation_RecvMsg4(
            n_h, lambda/8,
            Presentation_n_c, lambda/8,
            n_v, lambda/8,
            m, l_dimension,
            Presentation_Holder_B,
            &H0_B,
            Q,
            V, V_attributes,
            HH, HH_attributes,
            List_BBZKP_index,
            &i1_ipk, d,
            &Presentation_pai_prime, time
        );
        Presentation_Holder_Time = Presentation_Holder_Time + time;

        h1.Presentation_SendMsg5(
            (h1.List_BBZKP.A_prime[List_BBZKP_index]),
            (h1.List_BBZKP.A_bar[List_BBZKP_index]),
            d, 
            &Presentation_pai_prime);

        v1.Presentation_RecvMsg5(
            n_h, lambda/8,
            Presentation_n_c, lambda/8,
            n_v, lambda/8,
            V, V_attributes,
            HH, HH_attributes,
            m, l_dimension,
            (h1.List_BBZKP.A_prime[List_BBZKP_index]),
            (h1.List_BBZKP.A_bar[List_BBZKP_index]),
            d, 
            &Presentation_pai_prime,
            Presentation_Holder_B,
            &Presentation_join_card_pai,
            &s_hat[List_BBZKP_index],
            &alpha[List_BBZKP_index],
            &e_prime[List_BBZKP_index],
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

            cout<< "*----- Join Phase (Average) ----*"<< endl;
            cout<< "Card     Time: "<< Total_Join_Card_Time/N << " ms" << endl;
            cout<< "Holder   Time: "<< Total_Join_Holder_Time/N << " ms" << endl;
            cout<< "Verifier Time: "<< Total_Join_Issuer_Time/N << " ms\n" << endl;

            cout<< "*----- Presentation Phase (Average) ----*"<< endl;
            cout<< "Card     Time: "<< Total_Presentation_Card_Time/N << " ms" << endl;
            cout<< "Holder   Time: "<< Total_Presentation_Holder_Time/N << " ms" << endl;
            cout<< "Verifier Time: "<< Total_Presentation_Verifier_Time/N << " ms\n" << endl;

            cout<< "*----- BBZKP Phase (Average) ----*"<< endl;
            cout<< "Issuer Time: "<< Total_BBZKP_Issuer_Time/N << " ms" << endl;
            cout<< "Holder Time: "<< Total_BBZKP_Holder_Time/N << " ms\n" << endl;




        }
        
    }

    mirkill(CURVE_ORDER);
    epoint_free(BASE_POINT);
    for(int i=0;i<l_dimension_add_two;i++) {
        epoint_free(h[i]);
    }
    epoint_free(g);
    epoint_free(g1);
    return 0;
}

