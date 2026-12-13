/*
    URLParser.cpp

    URLParser implementation (usage URLParser.h)
    Private Methods
    *   parse();
    *   parseAuthority();
    *   parseQuery();

    Public Methods
    *   getOriginalURL()
    *   getScheme()
    *   getHostname()
    *   getPort()
    *   getQuery()
    *   getFragment()
    *   getUsername()
    *   getPassword()
    *   getQueryParams()
    
    *   isIPv4()
    *   isIPv6()
    *   hasAuthority()
    *   hasFragment()
    *   hasQuery()
*/

#include <cctype>
#include <stdexcept>
#include <string>
#include <vector>
#include <unordered_map>
#include "../include/URLParser.h"

using namespace std;

//constructor
URLParser::URLParser(const string& url){
    URL.originalURL = url;
    parse();
};

// Private Methods

void URLParser::parse(){
    //parsing logic
    string url = URL.originalURL;
    const size_t n = url.size();
    const size_t npos = string::npos;

    auto fail = [](const char* why){
        URL.isvalid = false;
        throw invalid_argument(string("Invalid URL: ") + why);
    };

    if(n == 0) fail("empty string");

    //pos
    size_t schemeEnd = npos;
    size_t authorityStart = npos;
    size_t authorityEnd = npos;
    size_t hostStart = npos;
    size_t queryStart = npos;
    size_t fragmentStart = npos;

    bool schemePossible = true;
    bool schemeCharOk = true;
    bool seenAt = false;
    bool insideIPv6 = false;
    bool seenIPv6 = false;
    bool seenColon = false;    // ':' in host:port
    bool badPort = false;
    unsigned long port = 0;

    //single loop
    for(size_t i=0; i<n; i++){
        const unsigned char c = url[i];
        
        if(c <= 0x20 || c == 0x7F) fail("Invalid Character!");

        //never allowed unencoded
        if(c == '"' || c == '<' || c == '>' || c == '\\' || c == '^' ||
           c == '`' || c == '{' || c == '|' || c == '}')
            fail("Invalid Character!");

        if(c == '%' && (i+2>=n ||
            !isxdigit(static_cast<unsigned char>(url[i+1])) ||
            !isxdigit(static_cast<unsigned char>(url[i+2]))))
            fail("bad percent-encoding");

        //Authority
        if(c == '/' && authorityStart == npos && i+1 < n && url[i+1] == '/' &&
            (i == 0 || (schemeEnd != npos && i == schemeEnd+1))){
                authorityStart = hostStart = i + 2;
                schemePossible = false;
                i++; continue;
        }

        if(authorityStart != npos && authorityEnd == npos){
            if(c == '/' || c == '?' || c == '#'){
                authorityEnd = i;
            }else{
                if(c == '@'){
                    if(seenAt || insideIPv6 || seenIPv6) fail("unexpected @");
                    seenColon = badPort = false;    // that was userinfo
                    port = 0;
                    seenAt = true;
                    hostStart = i + 1;
                }else if(c == '['){
                    if(i != hostStart) fail("unexpected [");
                    insideIPv6 = seenIPv6 = true;
                }else if(c == ']'){
                    if(!insideIPv6 || url[i-1] == '[') fail("bad Ipv6 brackets");
                    insideIPv6 = false;
                    if(i+1 < n && url[i+1] != ':' && url[i+1] != '/' &&
                        url[i+1] != '?' && url[i+1] != '#'){
                            fail("unexpected text after ]");
                    };
                }else if(c == ':' && !insideIPv6){
                    if(seenColon) badPort = true;
                    seenColon = true;
                }else if(seenColon){
                    if(!isdigit(c)) badPort = true;
                    else if(port <= 65535) port = port * 10 + (c - '0');
                }
                continue;
            }
        }

        //brackets only belong around an IPv6 host
        if(c == '[' || c == ']') fail("unexpected bracket");
        
        //Scheme
        if(schemePossible){
            if(c == ':'){
                if(i == 0 || !schemeCharOk) fail("bad scheme");
                schemeEnd = i;
                schemePossible = false;
                continue;
            };
            if(c == '/' || c == '?' || c == '#'){
                schemePossible = false;
            }else if(!(isalpha(c) ||
                    (i > 0 && (isdigit(c) || 
                    c == '+' || c == '-' || c == '.')))){
                        schemeCharOk = false;
            }
        };

        //fragment
        if(c == '#'){
            if(fragmentStart != npos) fail("more than one #");
            fragmentStart = i + 1;
        };

        //Query
        if(c == '?' && queryStart == npos && fragmentStart == npos){
            queryStart = i + 1;
        };
    };

    if(insideIPv6) fail("unclosed []");

    const bool authority = authorityStart != npos;
    if(authority){
        if(authorityEnd == npos) authorityEnd = n;
        
        const bool isFile = schemeEnd == 4 &&
            tolower(static_cast<unsigned char>(url[0])) == 'f' &&
            tolower(static_cast<unsigned char>(url[1])) == 'i' &&
            tolower(static_cast<unsigned char>(url[2])) == 'l' &&
            tolower(static_cast<unsigned char>(url[3])) == 'e';
        
        const bool emptyHost = hostStart == authorityEnd || url[hostStart] == ':';

        if(emptyHost && !(isFile && authorityStart == authorityEnd)){
            fail("missing host");
        };
        if(badPort || port > 65535) fail("bad port");
    };   

    const size_t pathStart = authority ? authorityEnd : schemeEnd != npos ? schemeEnd + 1 : 0;
    const size_t pathEnd = queryStart != npos ? queryStart - 1 : fragmentStart != npos ? fragmentStart - 1 : n;
    const size_t queryEnd = fragmentStart != npos ? fragmentStart - 1 : n;

    URL.hasAuthority = authority;
    URL.hasQuery = queryStart != npos;
    URL.hasFragment = fragmentStart != npos;
    URL.isIPv6 = seenIPv6;

    URL.scheme = schemeEnd != npos ? url.substr(0, schemeEnd) : "";
    URL.path = url.substr(pathStart, pathEnd - pathStart);
    URL.query = URL.hasQuery ? url.substr(queryStart, queryEnd - queryStart) : "";
    URL.fragment = URL.hasFragment ? url.substr(fragmentStart) : "";

    if(URL.hasAuthority) parseAuthority();
    if(URL.hasQuery) parseQuery();
};

void URLParser::parseAuthority(){
    //parsing logic 
    // -username and password
};

void URLParser::parseQuery(){
    //parsing logic 
    // -query and query params
};

// Public Methods 

const string& URLParser::getOriginalURL() const{
    return URL.originalURL;
};

const string& URLParser::getScheme() const{
    return URL.scheme;
};

const string& URLParser::getHostname() const{
    return URL.hostname;
};

const string& URLParser::getPort() const{
    return URL.port;
};

const string& URLParser::getQuery() const{
    return URL.query;
};

const unordered_map<string, vector<string>>& URLParser::getQueryParams() const{
    return URL.queryParams;
};

const string& URLParser::getFragment() const{
    return URL.fragment;
};

const string& URLParser::getUsername() const{
    return URL.username;
};

const string& URLParser::getPassword() const{
    return URL.password;
};

bool URLParser::isIPv4() const{
    return URL.isIPv4;
};

bool URLParser::isIPv6() const{
    return URL.isIPv6;
};

bool URLParser::hasAuthority() const{
    return URL.hasAuthority;
};

bool URLParser::hasFragment() const{
    return URL.hasFragment;
};

bool URLParser::hasQuery() const{
    return URL.hasQuery;
};