#include <iostream>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <ctime>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <curl/curl.h>

// Change to your actual credentials and settings
const std::string access_key = "mr0PbSHDSWykTX9lTC5R";
const std::string secret_key = "UphVPZAGy9wkd4IrFNuImiWMSe7M7SSwKtzDwaqG";
const std::string region = "us-east-1";
const std::string service = "s3";
const std::string bucket = "devapp";
const std::string object_key = "joyandfun-cpp.png";
const std::string endpoint = "http://localhost:9999";

std::string sha256_hex(const std::string& data) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256((const unsigned char*)data.c_str(), data.size(), hash);
    std::ostringstream oss;
    for (auto c : hash)
        oss << std::hex << std::setw(2) << std::setfill('0') << (int)c;
    return oss.str();
}

std::string hmac_sha256_hex(const std::string& key, const std::string& data) {
    unsigned char* digest;
    digest = HMAC(EVP_sha256(), key.c_str(), key.length(),
                  (unsigned char*)data.c_str(), data.length(), NULL, NULL);
    std::ostringstream oss;
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++)
        oss << std::hex << std::setw(2) << std::setfill('0') << (int)digest[i];
    return oss.str();
}

std::string hmac_sha256_raw(const std::string& key, const std::string& data) {
    unsigned char* digest;
    unsigned int len = SHA256_DIGEST_LENGTH;
    unsigned char result[SHA256_DIGEST_LENGTH];
    HMAC(EVP_sha256(), key.c_str(), key.size(), (unsigned char*)data.c_str(), data.size(), result, &len);
    return std::string((char*)result, len);
}

std::string get_signature_key(const std::string& key, const std::string& date, const std::string& region, const std::string& service) {
    auto k_date = hmac_sha256_raw("AWS4" + key, date);
    auto k_region = hmac_sha256_raw(k_date, region);
    auto k_service = hmac_sha256_raw(k_region, service);
    auto k_signing = hmac_sha256_raw(k_service, "aws4_request");
    return k_signing;
}

std::string get_amz_date(std::string& date_stamp) {
    time_t now = time(0);
    struct tm t;
    gmtime_r(&now, &t);
    char buf1[17], buf2[9];
    strftime(buf1, sizeof(buf1), "%Y%m%dT%H%M%SZ", &t);
    strftime(buf2, sizeof(buf2), "%Y%m%d", &t);
    date_stamp = buf2;
    return buf1;
}

std::string read_file(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

int main() {
    std::string payload = read_file("joyandfun.png");
    std::string payload_hash = sha256_hex(payload);

    std::string date_stamp;
    std::string amz_date = get_amz_date(date_stamp);
    std::string canonical_uri = "/" + bucket + "/" + object_key;
    std::string host = "localhost:9999";

    std::string canonical_headers =
        "host:" + host + "\n" +
        "x-amz-content-sha256:" + payload_hash + "\n" +
        "x-amz-date:" + amz_date + "\n";

    std::string signed_headers = "host;x-amz-content-sha256;x-amz-date";

    std::string canonical_request =
        "PUT\n" + canonical_uri + "\n\n" +
        canonical_headers + "\n" +
        signed_headers + "\n" + payload_hash;

    std::string credential_scope = date_stamp + "/" + region + "/" + service + "/aws4_request";
    std::string string_to_sign =
        "AWS4-HMAC-SHA256\n" + amz_date + "\n" + credential_scope + "\n" + sha256_hex(canonical_request);

    std::string signing_key = get_signature_key(secret_key, date_stamp, region, service);
    std::string signature = hmac_sha256_hex(signing_key, string_to_sign);

    std::string authorization_header =
        "AWS4-HMAC-SHA256 Credential=" + access_key + "/" + credential_scope +
        ", SignedHeaders=" + signed_headers +
        ", Signature=" + signature;

    std::string url = endpoint + canonical_uri;

    // libcurl upload
    CURL* curl = curl_easy_init();
    if (curl) {
        struct curl_slist* headers = NULL;
        headers = curl_slist_append(headers, ("Authorization: " + authorization_header).c_str());
        headers = curl_slist_append(headers, ("x-amz-date: " + amz_date).c_str());
        headers = curl_slist_append(headers, ("x-amz-content-sha256: " + payload_hash).c_str());

        curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
        curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, "PUT");
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, payload.c_str());
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, payload.size());

        CURLcode res = curl_easy_perform(curl);
        if (res != CURLE_OK)
            std::cerr << "CURL error: " << curl_easy_strerror(res) << std::endl;
        else
            std::cout << "Upload successful" << std::endl;

        curl_easy_cleanup(curl);
        curl_slist_free_all(headers);
    }

    return 0;
}

