/*
    URLParser.h 

    initializes URLParser header files for browser requirements
*/
#pragma once

#include <string>
#include <vector>
#include <unordered_map>

using namespace std;

//URL component format
struct URLComponents{
    string scheme;
    
    string username;
    string password;

    string hostname;
    string port;

    string query;
    unordered_map<string, vector<string>> queryParams;

    string fragment;

    string originalURL;

    bool hasQuery = false;
    bool hasAuthority = false;
    bool hasFragment = false;

    bool isvalid = true;

    bool isIPv4 = false;
    bool isIPv6 = false;
};

class URLParser{
    private:
        URLComponents URL;

        //internal parsing methods
        void parse();
        void parseAuthority();
        void parseQuery();

    public:
        //constructor
        URLParser(const string& url);

        //public getters
        const string& getOriginalURL() const;

        const string& getScheme() const;
        
        const string& getHostname() const;
        const string& getPort() const;

        const string& getQuery() const;
        const string& getFragment() const;

        const string& getUsername() const;
        const string& getPassword() const;

        const unordered_map<string, vector<string>>& getQueryParams() const;

        bool isIPv4() const;
        bool isIPv6() const;
        
        bool hasAuthority() const;
        bool hasFragment() const;
        bool hasQuery() const;
};