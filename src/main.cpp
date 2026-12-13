/*
    main.cpp

    Welp this just tests whatever im currently building yeah
*/

#include <iostream>
#include "../include/URLParser.h"

using namespace std;

int main(){
    string url;
    cin >> url;

    URLParser parser(url);

    cout << "url " << url;
    cout << "Hostname: " << parser.getHostname();

    return 0;
}
