#include<stdio.h>
int febi(int x){
if(x==1||x==2)return 1;
else return febi(x-1)+febi(x-2);
}
int main (){
int t=10;
t=febi(t);
return 0;
}
