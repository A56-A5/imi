/*
    URLParser.cpp

    URLParser implementation (usage URLParser.h)
    Private Methods
    *   parse()
    *   parseAuthority()
    *   parseQuery()
    *   percentDecode()

    Public Methods
    *   getOriginalURL()
    *   getScheme()
    *   getHostname()
    *   getPort()
    *   getQuery()
    *   getPath()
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

// Helpers

static bool checkIPv4(const string& host){
    //four numbers (0-255) separated by '.'
    int parts = 0, value = 0, digits = 0;

    for(size_t i=0; i<=host.size(); i++){
        if(i == host.size() || host[i] == '.'){
            if(digits == 0 || value > 255) return false;
            parts++;
            value = digits = 0;
        }else if(isdigit(static_cast<unsigned char>(host[i])) && digits < 3){
            value = value * 10 + (host[i] - '0');
            digits++;
        }else{
            return false;
        };
    };

    return parts == 4;
};

static bool checkIPv6(string address){
    //address without the brackets
    const size_t zone = address.find("%25");

    if(zone != string::npos){
        if(zone + 3 == address.size()) return false;    // empty zone id
        address.erase(zone);
    };

    const size_t n = address.size();
    size_t i = 0;
    int groups = 0;
    bool compressed = false;    // '::' seen

    if(address.compare(0, 2, "::") == 0){
        compressed = true;
        i = 2;
    };

    while(i < n){
        size_t end = address.find(':', i);

        if(end == string::npos) end = n;

        const string part = address.substr(i, end - i);

        //IPv4 tail, counts as two groups
        if(part.find('.') != string::npos){
            if(end != n || !checkIPv4(part)) return false;
            groups += 2;
            break;
        };

        if(part.empty() || part.size() > 4) return false;

        for(const unsigned char c : part){
            if(!isxdigit(c)) return false;
        };

        groups++;

        if(end == n) break;

        i = end + 1;

        if(i < n && address[i] == ':'){
            if(compressed) return false;
            compressed = true;
            i++;
        }else if(i == n){
            return false;    // trailing single ':'
        };
    };

    return compressed ? groups < 8 : groups == 8;
};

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

    auto fail = [this](const char* why){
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
    size_t posPortStart = npos;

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
                    posPortStart = npos;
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
                    posPortStart = i + 1;
                }else if(seenColon){
                    if(!isdigit(c)) badPort = true;
                    else if(port > 6553 || (port == 6553 && c > '5')) badPort = true;
                    else port = port * 10 + (c - '0');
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
        if(seenColon && posPortStart == authorityEnd) fail("empty port");
        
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
    URL.isIPv4 = false;
    URL.isIPv6 = seenIPv6;

    URL.scheme = schemeEnd != npos ? url.substr(0, schemeEnd) : "";
    URL.path = url.substr(pathStart, pathEnd - pathStart);
    URL.query = URL.hasQuery ? url.substr(queryStart, queryEnd - queryStart) : "";
    URL.fragment = URL.hasFragment ? url.substr(fragmentStart) : "";

    vector<size_t> pos = {
        authorityStart,
        authorityEnd,
        hostStart,
        seenAt ? hostStart - 1 : npos,
        seenColon ? posPortStart - 1 : npos
    };

    if(URL.hasAuthority) parseAuthority(pos);
    if(URL.hasQuery) parseQuery();

    //validate IP hosts
    if(seenIPv6){
        if(!checkIPv6(URL.hostname.substr(1, URL.hostname.size() - 2)))
            fail("bad IPv6 address");
    }else{
        URL.isIPv4 = checkIPv4(URL.hostname);
    };
};

void URLParser::parseAuthority(const vector<size_t>& pos){
    //parsing logic 
    const string& url = URL.originalURL;
    const size_t npos = string::npos; 

    if(pos[3] != npos){
        string userinfo = url.substr(pos[0], pos[3] - pos[0]);
        
        size_t colon = userinfo.find(':');

        if(colon != npos){
            URL.username = userinfo.substr(0, colon);
            URL.password = userinfo.substr(colon + 1);
        }else{
            URL.username = userinfo;
        }
    }
    size_t hostEnd = pos[4] != npos ? pos[4] : pos[1];

    URL.hostname = url.substr(pos[2], hostEnd - pos[2]);

    if(pos[4] != npos){
        URL.port = url.substr(pos[4] + 1, pos[1] - pos[4] - 1);
    };
};

void URLParser::parseQuery(){
    //parsequery with decoding
    const string& query = URL.query;
    size_t start = 0;
    size_t n = query.size();

    while(start < n){
        size_t end = query.find('&', start);

        if(end == string::npos) end = n;

        //skip empty parameters (&&)
        if(end == start){
            start++;
            continue;
        };

        string param = query.substr(start, end - start);

        size_t equal = param.find('=');

        string key = percentDecode(param.substr(0, equal));

        string value = (equal != string::npos)
            ? percentDecode(param.substr(equal + 1))
            : "";

        URL.queryParams[key].push_back(value);

        start = end + 1;
    };
};

string URLParser::percentDecode(const string& input){
    string result;
    result.reserve(input.size());

    for(size_t i = 0; i < input.size(); i++){
        if(input[i] == '%'){
            // Convert two hexadecimal characters into one byte
            int high = isdigit(input[i+1])
                ? input[i+1] - '0'
                : tolower(input[i+1]) - 'a' + 10;

            int low = isdigit(input[i+2])
                ? input[i+2] - '0'
                : tolower(input[i+2]) - 'a' + 10;

            result += static_cast<char>((high << 4) | low);
            i += 2;
        }else{
            result += input[i];
        };
    };

    return result;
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

const string& URLParser::getPath() const{
    return URL.path;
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