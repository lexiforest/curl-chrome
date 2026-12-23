#include "curl_setup.h"
#include <curl/curl.h>
#include "impersonate.h"

const struct impersonate_opts impersonations[] = {
  {
    .target = "chrome100",
    .alias = "chrome100",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "ECDHE-ECDSA-AES128-GCM-SHA256:"
      "ECDHE-RSA-AES128-GCM-SHA256:"
      "ECDHE-ECDSA-AES256-GCM-SHA384:"
      "ECDHE-RSA-AES256-GCM-SHA384:"
      "ECDHE-ECDSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-AES128-SHA:"
      "ECDHE-RSA-AES256-SHA:"
      "AES128-GCM-SHA256:"
      "AES256-GCM-SHA384:"
      "AES128-SHA:"
      "AES256-SHA",
    .npn = false,
    .alpn = true,
    .alps = true,
    .tls_session_ticket = true,
    .cert_compression = "brotli",
    .http_headers = {
      "sec-ch-ua: \" Not A;Brand\";v=\"99\", \"Chromium\";v=\"100\", \"Google Chrome\";v=\"100\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"Windows\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/100.0.4896.75 Safari/537.36",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br",
      "Accept-Language: en-US,en;q=0.9"
    },
    .http2_settings = "1:65536;3:1000;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,cookie",
    .form_boundary = "webkit",
  },
  {
    .target = "chrome101",
    .alias = "chrome101",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "ECDHE-ECDSA-AES128-GCM-SHA256:"
      "ECDHE-RSA-AES128-GCM-SHA256:"
      "ECDHE-ECDSA-AES256-GCM-SHA384:"
      "ECDHE-RSA-AES256-GCM-SHA384:"
      "ECDHE-ECDSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-AES128-SHA:"
      "ECDHE-RSA-AES256-SHA:"
      "AES128-GCM-SHA256:"
      "AES256-GCM-SHA384:"
      "AES128-SHA:"
      "AES256-SHA",
    .npn = false,
    .alpn = true,
    .alps = true,
    .tls_session_ticket = true,
    .cert_compression = "brotli",
    .http_headers = {
      "sec-ch-ua: \" Not A;Brand\";v=\"99\", \"Chromium\";v=\"101\", \"Google Chrome\";v=\"101\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"Windows\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/101.0.4951.67 Safari/537.36",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br",
      "Accept-Language: en-US,en;q=0.9"
    },
    .http2_settings = "1:65536;3:1000;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,cookie",
    .form_boundary = "webkit",
  },
  {
    .target = "chrome104",
    .alias = "chrome104",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "ECDHE-ECDSA-AES128-GCM-SHA256:"
      "ECDHE-RSA-AES128-GCM-SHA256:"
      "ECDHE-ECDSA-AES256-GCM-SHA384:"
      "ECDHE-RSA-AES256-GCM-SHA384:"
      "ECDHE-ECDSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-AES128-SHA:"
      "ECDHE-RSA-AES256-SHA:"
      "AES128-GCM-SHA256:"
      "AES256-GCM-SHA384:"
      "AES128-SHA:"
      "AES256-SHA",
    .npn = false,
    .alpn = true,
    .alps = true,
    .tls_session_ticket = true,
    .cert_compression = "brotli",
    .http_headers = {
      "sec-ch-ua: \"Chromium\";v=\"104\", \" Not A;Brand\";v=\"99\", \"Google Chrome\";v=\"104\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"Windows\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/104.0.0.0 Safari/537.36",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br",
      "Accept-Language: en-US,en;q=0.9"
    },
    .http2_settings = "1:65536;3:1000;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,cookie",
    .form_boundary = "webkit",
  },
  {
    .target = "chrome107",
    .alias = "chrome107",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "ECDHE-ECDSA-AES128-GCM-SHA256:"
      "ECDHE-RSA-AES128-GCM-SHA256:"
      "ECDHE-ECDSA-AES256-GCM-SHA384:"
      "ECDHE-RSA-AES256-GCM-SHA384:"
      "ECDHE-ECDSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-AES128-SHA:"
      "ECDHE-RSA-AES256-SHA:"
      "AES128-GCM-SHA256:"
      "AES256-GCM-SHA384:"
      "AES128-SHA:"
      "AES256-SHA",
    .npn = false,
    .alpn = true,
    .alps = true,
    .tls_session_ticket = true,
    .cert_compression = "brotli",
    .http_headers = {
      "sec-ch-ua: \"Google Chrome\";v=\"107\", \"Chromium\";v=\"107\", \"Not=A?Brand\";v=\"24\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"Windows\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/107.0.0.0 Safari/537.36",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br",
      "Accept-Language: en-US,en;q=0.9"
    },
    .http2_settings = "1:65536;2:0;3:1000;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,cookie",
    .form_boundary = "webkit",
  },
  {
    .target = "chrome110",
    .alias = "chrome110",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "ECDHE-ECDSA-AES128-GCM-SHA256:"
      "ECDHE-RSA-AES128-GCM-SHA256:"
      "ECDHE-ECDSA-AES256-GCM-SHA384:"
      "ECDHE-RSA-AES256-GCM-SHA384:"
      "ECDHE-ECDSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-AES128-SHA:"
      "ECDHE-RSA-AES256-SHA:"
      "AES128-GCM-SHA256:"
      "AES256-GCM-SHA384:"
      "AES128-SHA:"
      "AES256-SHA",
    .npn = false,
    .alpn = true,
    .alps = true,
    .tls_permute_extensions = true,
    .tls_session_ticket = true,
    .cert_compression = "brotli",
    .http_headers = {
      "sec-ch-ua: \"Chromium\";v=\"110\", \"Not A(Brand\";v=\"24\", \"Google Chrome\";v=\"110\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"Windows\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/110.0.0.0 Safari/537.36",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br",
      "Accept-Language: en-US,en;q=0.9"
    },
    .http2_settings = "1:65536;2:0;3:1000;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,cookie",
    .form_boundary = "webkit",
  },
  {
    .target = "chrome116",
    .alias = "chrome116",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "ECDHE-ECDSA-AES128-GCM-SHA256:"
      "ECDHE-RSA-AES128-GCM-SHA256:"
      "ECDHE-ECDSA-AES256-GCM-SHA384:"
      "ECDHE-RSA-AES256-GCM-SHA384:"
      "ECDHE-ECDSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-AES128-SHA:"
      "ECDHE-RSA-AES256-SHA:"
      "AES128-GCM-SHA256:"
      "AES256-GCM-SHA384:"
      "AES128-SHA:"
      "AES256-SHA",
    .npn = false,
    .alpn = true,
    .alps = true,
    .tls_permute_extensions = true,
    .tls_session_ticket = true,
    .cert_compression = "brotli",
    .http_headers = {
      "sec-ch-ua: \"Chromium\";v=\"116\", \"Not)A;Brand\";v=\"24\", \"Google Chrome\";v=\"116\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"Windows\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/116.0.0.0 Safari/537.36",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br",
      "Accept-Language: en-US,en;q=0.9"
    },
    .http2_settings = "1:65536;2:0;3:1000;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,cookie",
    .form_boundary = "webkit",
  },
  {
    .target = "chrome119",
    .alias = "chrome119",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "ECDHE-ECDSA-AES128-GCM-SHA256:"
      "ECDHE-RSA-AES128-GCM-SHA256:"
      "ECDHE-ECDSA-AES256-GCM-SHA384:"
      "ECDHE-RSA-AES256-GCM-SHA384:"
      "ECDHE-ECDSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-AES128-SHA:"
      "ECDHE-RSA-AES256-SHA:"
      "AES128-GCM-SHA256:"
      "AES256-GCM-SHA384:"
      "AES128-SHA:"
      "AES256-SHA",
    .npn = false,
    .alpn = true,
    .alps = true,
    .tls_permute_extensions = true,
    .tls_session_ticket = true,
    .cert_compression = "brotli",
    .http_headers = {
      "sec-ch-ua: \"Google Chrome\";v=\"119\", \"Chromium\";v=\"119\", \"Not?A_Brand\";v=\"24\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"macOS\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br",
      "Accept-Language: en-US,en;q=0.9"
    },
    .http2_settings = "1:65536;2:0;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .ech = "true",
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,cookie",
    .form_boundary = "webkit",
  },
  {
    .target = "chrome120",
    .alias = "chrome120",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "ECDHE-ECDSA-AES128-GCM-SHA256:"
      "ECDHE-RSA-AES128-GCM-SHA256:"
      "ECDHE-ECDSA-AES256-GCM-SHA384:"
      "ECDHE-RSA-AES256-GCM-SHA384:"
      "ECDHE-ECDSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-AES128-SHA:"
      "ECDHE-RSA-AES256-SHA:"
      "AES128-GCM-SHA256:"
      "AES256-GCM-SHA384:"
      "AES128-SHA:"
      "AES256-SHA",
    .npn = false,
    .alpn = true,
    .alps = true,
    .tls_permute_extensions = true,
    .tls_session_ticket = true,
    .cert_compression = "brotli",
    .http_headers = {
      "sec-ch-ua: \"Not_A Brand\";v=\"8\", \"Chromium\";v=\"120\", \"Google Chrome\";v=\"120\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"macOS\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br",
      "Accept-Language: en-US,en;q=0.9"
    },
    .http2_settings = "1:65536;2:0;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .ech = "true",
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,cookie",
    .form_boundary = "webkit",
  },
  {
    .target = "chrome123",
    .alias = "chrome123",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "ECDHE-ECDSA-AES128-GCM-SHA256:"
      "ECDHE-RSA-AES128-GCM-SHA256:"
      "ECDHE-ECDSA-AES256-GCM-SHA384:"
      "ECDHE-RSA-AES256-GCM-SHA384:"
      "ECDHE-ECDSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-AES128-SHA:"
      "ECDHE-RSA-AES256-SHA:"
      "AES128-GCM-SHA256:"
      "AES256-GCM-SHA384:"
      "AES128-SHA:"
      "AES256-SHA",
    .npn = false,
    .alpn = true,
    .alps = true,
    .tls_permute_extensions = true,
    .tls_session_ticket = true,
    .cert_compression = "brotli",
    .http_headers = {
      "sec-ch-ua: \"Google Chrome\";v=\"123\", \"Not:A-Brand\";v=\"8\", \"Chromium\";v=\"123\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"macOS\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br, zstd",
      "Accept-Language: en-US,en;q=0.9"
    },
    .http2_settings = "1:65536;2:0;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .ech = "true",
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,cookie",
    .form_boundary = "webkit",
  },
  {
    .target = "chrome124",
    .alias = "chrome124",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "ECDHE-ECDSA-AES128-GCM-SHA256:"
      "ECDHE-RSA-AES128-GCM-SHA256:"
      "ECDHE-ECDSA-AES256-GCM-SHA384:"
      "ECDHE-RSA-AES256-GCM-SHA384:"
      "ECDHE-ECDSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-AES128-SHA:"
      "ECDHE-RSA-AES256-SHA:"
      "AES128-GCM-SHA256:"
      "AES256-GCM-SHA384:"
      "AES128-SHA:"
      "AES256-SHA",
    .curves = "X25519Kyber768Draft00:X25519:P-256:P-384",
    .npn = false,
    .alpn = true,
    .alps = true,
    .tls_permute_extensions = true,
    .tls_session_ticket = true,
    .cert_compression = "brotli",
    .http_headers = {
      "sec-ch-ua: \"Chromium\";v=\"124\", \"Google Chrome\";v=\"124\", \"Not-A.Brand\";v=\"99\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"macOS\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br, zstd",
      "Accept-Language: en-US,en;q=0.9",
      "Priority: u=0, i"
    },
    .http2_settings = "1:65536;2:0;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .ech = "true",
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,priority,cookie",
    .form_boundary = "webkit",
  },
  {
    .target = "chrome131",
    .alias = "chrome131",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "ECDHE-ECDSA-AES128-GCM-SHA256:"
      "ECDHE-RSA-AES128-GCM-SHA256:"
      "ECDHE-ECDSA-AES256-GCM-SHA384:"
      "ECDHE-RSA-AES256-GCM-SHA384:"
      "ECDHE-ECDSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-AES128-SHA:"
      "ECDHE-RSA-AES256-SHA:"
      "AES128-GCM-SHA256:"
      "AES256-GCM-SHA384:"
      "AES128-SHA:"
      "AES256-SHA",
    .curves = "X25519MLKEM768:X25519:P-256:P-384",
    .npn = false,
    .alpn = true,
    .alps = true,
    .tls_permute_extensions = true,
    .tls_session_ticket = true,
    .cert_compression = "brotli",
    .http_headers = {
      "sec-ch-ua: \"Google Chrome\";v=\"131\", \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"macOS\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br, zstd",
      "Accept-Language: en-US,en;q=0.9",
      "Priority: u=0, i"
    },
    .http2_settings = "1:65536;2:0;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .ech = "true",
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,priority,cookie",
    .form_boundary = "webkit",
  },
  {
    .target = "chrome131_android",
    .alias = "chrome131_android",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "ECDHE-ECDSA-AES128-GCM-SHA256:"
      "ECDHE-RSA-AES128-GCM-SHA256:"
      "ECDHE-ECDSA-AES256-GCM-SHA384:"
      "ECDHE-RSA-AES256-GCM-SHA384:"
      "ECDHE-ECDSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-AES128-SHA:"
      "ECDHE-RSA-AES256-SHA:"
      "AES128-GCM-SHA256:"
      "AES256-GCM-SHA384:"
      "AES128-SHA:"
      "AES256-SHA",
    .curves = "X25519:P-256:P-384",
    .npn = false,
    .alpn = true,
    .alps = true,
    .tls_permute_extensions = true,
    .tls_session_ticket = true,
    .cert_compression = "brotli",
    .http_headers = {
      "sec-ch-ua: \"Google Chrome\";v=\"131\", \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"Android\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br, zstd",
      "Accept-Language: en-US,en;q=0.9",
      "Priority: u=0, i"
    },
    .http2_settings = "1:65536;2:0;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .ech = "true",
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,priority,cookie",
    .form_boundary = "webkit",
  },
  {
    .target = "chrome133a",
    .alias = "chrome133a",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "ECDHE-ECDSA-AES128-GCM-SHA256:"
      "ECDHE-RSA-AES128-GCM-SHA256:"
      "ECDHE-ECDSA-AES256-GCM-SHA384:"
      "ECDHE-RSA-AES256-GCM-SHA384:"
      "ECDHE-ECDSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-AES128-SHA:"
      "ECDHE-RSA-AES256-SHA:"
      "AES128-GCM-SHA256:"
      "AES256-GCM-SHA384:"
      "AES128-SHA:"
      "AES256-SHA",
    .curves = "X25519MLKEM768:X25519:P-256:P-384",
    .npn = false,
    .alpn = true,
    .alps = true,
    .tls_permute_extensions = true,
    .tls_session_ticket = true,
    .cert_compression = "brotli",
    .http_headers = {
      "sec-ch-ua: \"Not(A:Brand\";v=\"99\", \"Google Chrome\";v=\"133\", \"Chromium\";v=\"133\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"macOS\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br, zstd",
      "Accept-Language: en-US,en;q=0.9",
      "Priority: u=0, i"
    },
    .http2_settings = "1:65536;2:0;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .ech = "true",
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = true,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,priority,cookie",
    .form_boundary = "webkit",
  },
  {
    .target = "chrome136",
    .alias = "chrome136",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "ECDHE-ECDSA-AES128-GCM-SHA256:"
      "ECDHE-RSA-AES128-GCM-SHA256:"
      "ECDHE-ECDSA-AES256-GCM-SHA384:"
      "ECDHE-RSA-AES256-GCM-SHA384:"
      "ECDHE-ECDSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-AES128-SHA:"
      "ECDHE-RSA-AES256-SHA:"
      "AES128-GCM-SHA256:"
      "AES256-GCM-SHA384:"
      "AES128-SHA:"
      "AES256-SHA",
    .curves = "X25519MLKEM768:X25519:P-256:P-384",
    .npn = false,
    .alpn = true,
    .alps = true,
    .tls_permute_extensions = true,
    .tls_session_ticket = true,
    .cert_compression = "brotli",
    .http_headers = {
      "sec-ch-ua: \"Chromium\";v=\"136\", \"Google Chrome\";v=\"136\", \"Not.A/Brand\";v=\"99\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"macOS\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br, zstd",
      "Accept-Language: en-US,en;q=0.9",
      "Priority: u=0, i"
    },
    .http2_settings = "1:65536;2:0;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .ech = "true",
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = true,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,priority,cookie",
    .form_boundary = "webkit",
  },
  {
    .target = "chrome142",
    .alias = "chrome142",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "ECDHE-ECDSA-AES128-GCM-SHA256:"
      "ECDHE-RSA-AES128-GCM-SHA256:"
      "ECDHE-ECDSA-AES256-GCM-SHA384:"
      "ECDHE-RSA-AES256-GCM-SHA384:"
      "ECDHE-ECDSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-AES128-SHA:"
      "ECDHE-RSA-AES256-SHA:"
      "AES128-GCM-SHA256:"
      "AES256-GCM-SHA384:"
      "AES128-SHA:"
      "AES256-SHA",
    .curves = "X25519MLKEM768:X25519:P-256:P-384",
    .npn = false,
    .alpn = true,
    .alps = true,
    .tls_permute_extensions = true,
    .tls_session_ticket = true,
    .cert_compression = "brotli",
    .http_headers = {
      "sec-ch-ua: \"Chromium\";v=\"142\", \"Google Chrome\";v=\"142\", \"Not_A Brand\";v=\"99\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"macOS\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br, zstd",
      "Accept-Language: en-US,en;q=0.9",
      "Priority: u=0, i"
    },
    .http2_settings = "1:65536;2:0;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .ech = "true",
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = true,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,priority,cookie",
    .form_boundary = "webkit",
  },
  {
    .target = "chrome145",
    .alias = "chrome145",
    .quic_initial_packet_number = 1,
    .quic_shared_packet_number = true,
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "ECDHE-ECDSA-AES128-GCM-SHA256:"
      "ECDHE-RSA-AES128-GCM-SHA256:"
      "ECDHE-ECDSA-AES256-GCM-SHA384:"
      "ECDHE-RSA-AES256-GCM-SHA384:"
      "ECDHE-ECDSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-AES128-SHA:"
      "ECDHE-RSA-AES256-SHA:"
      "AES128-GCM-SHA256:"
      "AES256-GCM-SHA384:"
      "AES128-SHA:"
      "AES256-SHA",
    .curves = "X25519MLKEM768:X25519:P-256:P-384",
    .sig_hash_algs =
      "ecdsa_secp256r1_sha256:"
      "rsa_pss_rsae_sha256:"
      "rsa_pkcs1_sha256:"
      "ecdsa_secp384r1_sha384:"
      "rsa_pss_rsae_sha384:"
      "rsa_pkcs1_sha384:"
      "rsa_pss_rsae_sha512:"
      "rsa_pkcs1_sha512",
    .http3_sig_hash_algs =
      "ecdsa_secp256r1_sha256:"
      "rsa_pss_rsae_sha256:"
      "rsa_pkcs1_sha256:"
      "ecdsa_secp384r1_sha384:"
      "rsa_pss_rsae_sha384:"
      "rsa_pkcs1_sha384:"
      "rsa_pss_rsae_sha512:"
      "rsa_pkcs1_sha512:"
      "rsa_pkcs1_sha1",
    .npn = false,
    .alpn = true,
    .alps = true,
    .tls_permute_extensions = true,
    .tls_session_ticket = true,
    .cert_compression = "brotli",
    .http_headers = {
      "sec-ch-ua: \"Not:A-Brand\";v=\"99\", \"Google Chrome\";v=\"145\", \"Chromium\";v=\"145\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"macOS\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br, zstd",
      "Accept-Language: en-US,en;q=0.9",
      "Priority: u=0, i"
    },
    .http2_settings = "1:65536;2:0;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .http3_settings = "1:65536;6:262144;7:100;51:1;GREASE",
    .http3_pseudo_headers_order = "masp",
    .quic_cid_length = "webkit",
    .quic_transport_parameters = "1:30000;3:1472;4:15728640;5:6291456;6:6291456;7:6291456;8:100;9:103;15:;17:1@1,GREASE;32:65536;12583:AUTO;18258:1;GREASE",
    .http3_tls_extension_order = "0-10-13-16-27-43-45-51-57-17613-65037",
    .ech = "true",
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = true,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,priority,cookie",
    .form_boundary = "webkit",
  },
  {
    .target = "chrome146",
    .alias = "chrome146",
    .quic_initial_packet_number = 1,
    .quic_shared_packet_number = true,
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "ECDHE-ECDSA-AES128-GCM-SHA256:"
      "ECDHE-RSA-AES128-GCM-SHA256:"
      "ECDHE-ECDSA-AES256-GCM-SHA384:"
      "ECDHE-RSA-AES256-GCM-SHA384:"
      "ECDHE-ECDSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-AES128-SHA:"
      "ECDHE-RSA-AES256-SHA:"
      "AES128-GCM-SHA256:"
      "AES256-GCM-SHA384:"
      "AES128-SHA:"
      "AES256-SHA",
    .curves = "X25519MLKEM768:X25519:P-256:P-384",
    .sig_hash_algs =
      "ecdsa_secp256r1_sha256:"
      "rsa_pss_rsae_sha256:"
      "rsa_pkcs1_sha256:"
      "ecdsa_secp384r1_sha384:"
      "rsa_pss_rsae_sha384:"
      "rsa_pkcs1_sha384:"
      "rsa_pss_rsae_sha512:"
      "rsa_pkcs1_sha512",
    .http3_sig_hash_algs =
      "ecdsa_secp256r1_sha256:"
      "rsa_pss_rsae_sha256:"
      "rsa_pkcs1_sha256:"
      "ecdsa_secp384r1_sha384:"
      "rsa_pss_rsae_sha384:"
      "rsa_pkcs1_sha384:"
      "rsa_pss_rsae_sha512:"
      "rsa_pkcs1_sha512:"
      "rsa_pkcs1_sha1",
    .npn = false,
    .alpn = true,
    .alps = true,
    .tls_permute_extensions = true,
    .tls_session_ticket = true,
    .cert_compression = "brotli",
    .http_headers = {
      "sec-ch-ua: \"Chromium\";v=\"146\", \"Not-A.Brand\";v=\"24\", \"Google Chrome\";v=\"146\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"macOS\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br, zstd",
      "Accept-Language: en-US,en;q=0.9",
      "Priority: u=0, i"
    },
    .http2_settings = "1:65536;2:0;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .http3_settings = "1:65536;6:262144;7:100;51:1;GREASE",
    .http3_pseudo_headers_order = "masp",
    .quic_cid_length = "webkit",
    .quic_transport_parameters = "1:30000;3:1472;4:15728640;5:6291456;6:6291456;7:6291456;8:100;9:103;15:;17:1@1,GREASE;32:65536;12583:AUTO;12584:0x4f524947;GREASE",
    .http3_tls_extension_order = "0-10-13-16-27-43-45-51-57-17613-65037",
    .ech = "true",
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = true,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,priority,cookie",
    .form_boundary = "webkit",
  },
  {
    .target = "chrome150",
    .alias = "chrome150",
    .quic_initial_packet_number = 1,
    .quic_shared_packet_number = true,
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "ECDHE-ECDSA-AES128-GCM-SHA256:"
      "ECDHE-RSA-AES128-GCM-SHA256:"
      "ECDHE-ECDSA-AES256-GCM-SHA384:"
      "ECDHE-RSA-AES256-GCM-SHA384:"
      "ECDHE-ECDSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-AES128-SHA:"
      "ECDHE-RSA-AES256-SHA:"
      "AES128-GCM-SHA256:"
      "AES256-GCM-SHA384:"
      "AES128-SHA:"
      "AES256-SHA",
    .curves = "X25519MLKEM768:X25519:P-256:P-384",
    .sig_hash_algs =
      "mldsa44:"
      "mldsa65:"
      "mldsa87:"
      "ecdsa_secp256r1_sha256:"
      "rsa_pss_rsae_sha256:"
      "rsa_pkcs1_sha256:"
      "ecdsa_secp384r1_sha384:"
      "rsa_pss_rsae_sha384:"
      "rsa_pkcs1_sha384:"
      "rsa_pss_rsae_sha512:"
      "rsa_pkcs1_sha512",
    .http3_sig_hash_algs =
      "ecdsa_secp256r1_sha256:"
      "rsa_pss_rsae_sha256:"
      "rsa_pkcs1_sha256:"
      "ecdsa_secp384r1_sha384:"
      "rsa_pss_rsae_sha384:"
      "rsa_pkcs1_sha384:"
      "rsa_pss_rsae_sha512:"
      "rsa_pkcs1_sha512:"
      "rsa_pkcs1_sha1",
    .npn = false,
    .alpn = true,
    .alps = true,
    .tls_permute_extensions = true,
    .tls_session_ticket = true,
    .cert_compression = "brotli",
    .http_headers = {
      "sec-ch-ua: \"Not;A=Brand\";v=\"8\", \"Chromium\";v=\"150\", \"Google Chrome\";v=\"150\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"macOS\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br, zstd",
      "Accept-Language: en-US,en;q=0.9",
      "Priority: u=0, i"
    },
    .http2_settings = "1:65536;2:0;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .http3_settings = "1:65536;6:262144;7:100;51:1;GREASE",
    .http3_pseudo_headers_order = "masp",
    .quic_cid_length = "webkit",
    .quic_transport_parameters = "1:30000;3:1472;4:15728640;5:6291456;6:6291456;7:6291456;8:100;9:103;15:;17:1@1,GREASE;32:65536;12584:0x4f524947;GREASE",
    .http3_tls_extension_order = "0-10-13-16-27-43-45-51-57-17613-65037",
    .ech = "true",
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = true,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,priority,cookie",
    .form_boundary = "webkit",
  },
  {
    .target = "chrome151",
    .alias = "chrome151",
    .ciphers = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .curves = "X25519MLKEM768:X25519:P-256:P-384",
    .http3_curves = "X25519MLKEM768:X25519:P-256:P-384",
    .sig_hash_algs = "mldsa44:mldsa65:mldsa87:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512",
    .http3_sig_hash_algs = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512:rsa_pkcs1_sha1",
    .cert_compression = "brotli",
    .tls_delegated_credentials = NULL,
    .alpn = true,
    .alps = true,
    .ech = "true",
    .http_header_order = "host,sec-ch-ua,sec-ch-ua-mobile,sec-ch-ua-platform,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,sec-fetch-mode,sec-fetch-user,sec-fetch-dest,referer,accept-encoding,accept-language,priority,cookie",
    .http3_http_header_order = "sec-ch-ua,sec-ch-ua-mobile,sec-ch-ua-platform,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,sec-fetch-mode,sec-fetch-user,sec-fetch-dest,referer,accept-encoding,accept-language,priority,cookie",
    .tls_session_ticket = true,
    .tls_permute_extensions = true,
    .tls_grease = true,
    .tls_use_new_alps_codepoint = true,
    .tls_signed_cert_timestamps = true,
    .tls_record_size_limit = 0,
    .tls_key_shares_limit = 2,
    .tls_extension_order = NULL,
    .http2_settings = "1:65536;2:0;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_pseudo_headers_order = "masp",
    .http2_no_priority = false,
    .http3_settings = "1:65536;6:262144;7:100;51:1;GREASE",
    .http3_pseudo_headers_order = "masp",
    .http3_tls_extension_order = "17613-51-0-43-57-13-65037-10-45-16-27",
    .quic_transport_parameters = "5:6291456;12584:0x4f524947;8:100;9:103;17:1@1,GREASE;6:6291456;GREASE;1:30000;4:15728640;7:6291456;3:1472;15:AUTO;32:65536",
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,priority,cookie",
    .form_boundary = "webkit",
    .quic_cid_length = "webkit",
    .quic_initial_packet_number = 1,
    .quic_shared_packet_number = true,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .http_headers = {
      "sec-ch-ua: \"Not=A?Brand\";v=\"99\", \"Google Chrome\";v=\"151\", \"Chromium\";v=\"151\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"Windows\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br, zstd",
      "Accept-Language: en-US,en;q=0.9",
      "Priority: u=0, i",
    },
    .http3_headers = {
      "sec-ch-ua: \"Not=A?Brand\";v=\"99\", \"Google Chrome\";v=\"151\", \"Chromium\";v=\"151\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"Windows\"",
      "upgrade-insecure-requests: 1",
      "user-agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36",
      "accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "sec-fetch-site: none",
      "sec-fetch-mode: navigate",
      "sec-fetch-user: ?1",
      "sec-fetch-dest: document",
      "accept-encoding: gzip, deflate, br, zstd",
      "accept-language: en-US,en;q=0.9",
      "priority: u=0, i",
    },
  },
  {
    .target = "chrome151_macos",
    .alias = "chrome151_macos",
    .ciphers = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .curves = "X25519MLKEM768:X25519:P-256:P-384",
    .http3_curves = "X25519MLKEM768:X25519:P-256:P-384",
    .sig_hash_algs = "mldsa44:mldsa65:mldsa87:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512",
    .http3_sig_hash_algs = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512:rsa_pkcs1_sha1",
    .cert_compression = "brotli",
    .tls_delegated_credentials = NULL,
    .alpn = true,
    .alps = true,
    .ech = "true",
    .http_header_order = "host,sec-ch-ua,sec-ch-ua-mobile,sec-ch-ua-platform,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,sec-fetch-mode,sec-fetch-user,sec-fetch-dest,referer,accept-encoding,accept-language,priority,cookie",
    .http3_http_header_order = "sec-ch-ua,sec-ch-ua-mobile,sec-ch-ua-platform,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,sec-fetch-mode,sec-fetch-user,sec-fetch-dest,referer,accept-encoding,accept-language,priority,cookie",
    .tls_session_ticket = true,
    .tls_permute_extensions = true,
    .tls_grease = true,
    .tls_use_new_alps_codepoint = true,
    .tls_signed_cert_timestamps = true,
    .tls_record_size_limit = 0,
    .tls_key_shares_limit = 2,
    .tls_extension_order = NULL,
    .http2_settings = "1:65536;2:0;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_pseudo_headers_order = "masp",
    .http2_no_priority = false,
    .http3_settings = "1:65536;6:262144;7:100;51:1;GREASE",
    .http3_pseudo_headers_order = "masp",
    .http3_tls_extension_order = "17613-51-0-43-57-13-65037-10-45-16-27",
    .quic_transport_parameters = "5:6291456;12584:0x4f524947;8:100;9:103;17:1@1,GREASE;6:6291456;GREASE;1:30000;4:15728640;7:6291456;3:1472;15:AUTO;32:65536",
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,priority,cookie",
    .form_boundary = "webkit",
    .quic_cid_length = "webkit",
    .quic_initial_packet_number = 1,
    .quic_shared_packet_number = true,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .http_headers = {
      "sec-ch-ua: \"Not=A?Brand\";v=\"99\", \"Google Chrome\";v=\"151\", \"Chromium\";v=\"151\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"macOS\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br, zstd",
      "Accept-Language: en-US,en;q=0.9",
      "Priority: u=0, i",
    },
    .http3_headers = {
      "sec-ch-ua: \"Not=A?Brand\";v=\"99\", \"Google Chrome\";v=\"151\", \"Chromium\";v=\"151\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"macOS\"",
      "upgrade-insecure-requests: 1",
      "user-agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36",
      "accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "sec-fetch-site: none",
      "sec-fetch-mode: navigate",
      "sec-fetch-user: ?1",
      "sec-fetch-dest: document",
      "accept-encoding: gzip, deflate, br, zstd",
      "accept-language: en-US,en;q=0.9",
      "priority: u=0, i",
    },
  },
  {
    .target = "chrome152",
    .alias = "chrome152",
    .ciphers = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .curves = "X25519MLKEM768:X25519:P-256:P-384",
    .http3_curves = "X25519MLKEM768:X25519:P-256:P-384",
    .sig_hash_algs = "mldsa44:mldsa65:mldsa87:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512",
    .http3_sig_hash_algs = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512:rsa_pkcs1_sha1",
    .cert_compression = "brotli",
    .tls_delegated_credentials = NULL,
    .tls_trust_anchors = "11129.9.11,11129.9.7,52580.200109.1.18,11129.9.10,11129.9.8,44947.2.13,44947.2.14,44947.2.1,52580.200109.1.11,11129.9.15,44947.2.20,11129.9.1,11129.9.4,11129.9.12,44947.2.18,44947.2.15,11129.9.13,52580.200109.1.13,52580.200109.1.10,52580.200109.1.12,52580.200109.1.9,11129.9.6,52580.200109.1.7,11129.9.5,44947.2.6,52580.200109.1.19,44947.2.19,52580.200109.1.8",
    .tls_trust_anchors_permute = true,
    .alpn = true,
    .alps = true,
    .ech = "true",
    .http_header_order =
      "host,sec-ch-ua,sec-ch-ua-mobile,sec-ch-ua-platform,"
      "upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,referer,accept-encoding,"
      "accept-language,priority,cookie",
    .http3_http_header_order = "sec-ch-ua,sec-ch-ua-mobile,sec-ch-ua-platform,user-agent,accept,sec-fetch-site,sec-fetch-mode,sec-fetch-dest,referer,accept-encoding,accept-language,priority,cookie",
    .tls_session_ticket = true,
    .tls_permute_extensions = true,
    .tls_grease = true,
    .tls_grease_sigalgs = true,
    .tls_use_new_alps_codepoint = true,
    .tls_signed_cert_timestamps = true,
    .tls_record_size_limit = 0,
    .tls_key_shares_limit = 2,
    .tls_extension_order = NULL,
    .http2_settings = "1:65536;2:0;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_pseudo_headers_order = "masp",
    .http2_no_priority = false,
    .http3_settings = "1:65536;6:262144;7:100;51:1;GREASE",
    .http3_pseudo_headers_order = "masp",
    .http3_tls_extension_order = "0-16-65037-43-17613-57-45-13-51-10-51764-27",
    .quic_transport_parameters = "12584:0x4f524947;15:AUTO;GREASE;4:15728640;32:65536;5:6291456;9:103;1:30000;6:6291456;7:6291456;17:1@1,GREASE;3:1472;8:100",
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,priority,cookie",
    .form_boundary = "webkit",
    .quic_cid_length = "webkit",
    .quic_initial_packet_number = 1,
    .quic_shared_packet_number = true,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .http_headers = {
      "sec-ch-ua: \"Chromium\";v=\"152\", \"Not?A_Brand\";v=\"24\", \"Google Chrome\";v=\"152\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"Windows\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br, zstd",
      "Accept-Language: en-US,en;q=0.9",
      "Priority: u=0, i",
    },
    .http3_headers = {
      "sec-ch-ua: \"Chromium\";v=\"152\", \"Not?A_Brand\";v=\"24\", \"Google Chrome\";v=\"152\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"Windows\"",
      "user-agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36",
      "accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "sec-fetch-site: none",
      "sec-fetch-mode: navigate",
      "sec-fetch-dest: document",
      "accept-encoding: gzip, deflate, br, zstd",
      "accept-language: en-US,en;q=0.9",
      "priority: u=1, i",
    },
  },
  {
    .target = "chrome152_macos",
    .alias = "chrome152_macos",
    .ciphers = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .curves = "X25519MLKEM768:X25519:P-256:P-384",
    .http3_curves = "X25519MLKEM768:X25519:P-256:P-384",
    .sig_hash_algs = "mldsa44:mldsa65:mldsa87:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512",
    .http3_sig_hash_algs = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512:rsa_pkcs1_sha1",
    .cert_compression = "brotli",
    .tls_delegated_credentials = NULL,
    .tls_trust_anchors = "11129.9.11,11129.9.7,52580.200109.1.18,11129.9.10,11129.9.8,44947.2.13,44947.2.14,44947.2.1,52580.200109.1.11,11129.9.15,44947.2.20,11129.9.1,11129.9.4,11129.9.12,44947.2.18,44947.2.15,11129.9.13,52580.200109.1.13,52580.200109.1.10,52580.200109.1.12,52580.200109.1.9,11129.9.6,52580.200109.1.7,11129.9.5,44947.2.6,52580.200109.1.19,44947.2.19,52580.200109.1.8",
    .tls_trust_anchors_permute = true,
    .alpn = true,
    .alps = true,
    .ech = "true",
    .http_header_order =
      "host,sec-ch-ua,sec-ch-ua-mobile,sec-ch-ua-platform,"
      "upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,referer,accept-encoding,"
      "accept-language,priority,cookie",
    .http3_http_header_order = "sec-ch-ua,sec-ch-ua-mobile,sec-ch-ua-platform,user-agent,accept,sec-fetch-site,sec-fetch-mode,sec-fetch-dest,referer,accept-encoding,accept-language,priority,cookie",
    .tls_session_ticket = true,
    .tls_permute_extensions = true,
    .tls_grease = true,
    .tls_grease_sigalgs = true,
    .tls_use_new_alps_codepoint = true,
    .tls_signed_cert_timestamps = true,
    .tls_record_size_limit = 0,
    .tls_key_shares_limit = 2,
    .tls_extension_order = NULL,
    .http2_settings = "1:65536;2:0;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_pseudo_headers_order = "masp",
    .http2_no_priority = false,
    .http3_settings = "1:65536;6:262144;7:100;51:1;GREASE",
    .http3_pseudo_headers_order = "masp",
    .http3_tls_extension_order = "0-16-65037-43-17613-57-45-13-51-10-51764-27",
    .quic_transport_parameters = "12584:0x4f524947;15:AUTO;GREASE;4:15728640;32:65536;5:6291456;9:103;1:30000;6:6291456;7:6291456;17:1@1,GREASE;3:1472;8:100",
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,priority,cookie",
    .form_boundary = "webkit",
    .quic_cid_length = "webkit",
    .quic_initial_packet_number = 1,
    .quic_shared_packet_number = true,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .http_headers = {
      "sec-ch-ua: \"Chromium\";v=\"152\", \"Not?A_Brand\";v=\"24\", \"Google Chrome\";v=\"152\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"macOS\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br, zstd",
      "Accept-Language: en-US,en;q=0.9",
      "Priority: u=0, i",
    },
    .http3_headers = {
      "sec-ch-ua: \"Chromium\";v=\"152\", \"Not?A_Brand\";v=\"24\", \"Google Chrome\";v=\"152\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"macOS\"",
      "user-agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36",
      "accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "sec-fetch-site: none",
      "sec-fetch-mode: navigate",
      "sec-fetch-dest: document",
      "accept-encoding: gzip, deflate, br, zstd",
      "accept-language: en-US,en;q=0.9",
      "priority: u=1, i",
    },
  },
  {
    .target = "chrome154",
    .alias = "chrome154",
    .ciphers = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .curves = "X25519MLKEM768:X25519:P-256:P-384",
    .http3_curves = "X25519MLKEM768:X25519:P-256:P-384",
    .sig_hash_algs = "mldsa44:mldsa65:mldsa87:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512",
    .http3_sig_hash_algs = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512:rsa_pkcs1_sha1",
    .cert_compression = "brotli",
    .tls_delegated_credentials = NULL,
    .tls_trust_anchors = "44947.2.1,44947.2.6,44947.2.13,44947.2.14,44947.2.15,44947.2.18,44947.2.19,44947.2.20,52580.200109.1.7,52580.200109.1.8,52580.200109.1.9,52580.200109.1.10,52580.200109.1.11,52580.200109.1.12,52580.200109.1.13,52580.200109.1.18,52580.200109.1.19,11129.9.1,11129.9.4,11129.9.5,11129.9.6,11129.9.7,11129.9.8,11129.9.10,11129.9.11,11129.9.12,11129.9.13,11129.9.15",
    .alpn = true,
    .alps = true,
    .ech = "true",
    .http_header_order =
      "sec-ch-ua,sec-ch-ua-mobile,sec-ch-ua-platform,"
      "upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,referer,accept-encoding,"
      "accept-language,priority,cookie",
    .http3_http_header_order = "sec-ch-ua,sec-ch-ua-mobile,sec-ch-ua-platform,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,sec-fetch-mode,sec-fetch-user,sec-fetch-dest,referer,accept-encoding,accept-language,priority,cookie",
    .tls_session_ticket = true,
    .tls_permute_extensions = true,
    .tls_grease = true,
    .tls_use_new_alps_codepoint = true,
    .tls_signed_cert_timestamps = true,
    .tls_record_size_limit = 0,
    .tls_key_shares_limit = 2,
    .tls_extension_order = NULL,
    .http2_settings = "1:65536;2:0;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_pseudo_headers_order = "masp",
    .http2_no_priority = false,
    .http3_settings = "1:65536;6:262144;7:100;51:1;GREASE",
    .http3_pseudo_headers_order = "masp",
    .http3_tls_extension_order = "10-43-51764-27-17613-65037-45-16-51-13-0-57",
    .quic_transport_parameters = "5:6291456;8:100;7:6291456;4:15728640;17:1@GREASE,1;15:AUTO;3:1472;6:6291456;12584:0x4f524947;9:103;GREASE;1:30000;32:65536",
    .split_cookies = true,
    .http_header_order_redirected =
      "upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,priority,cookie",
    .form_boundary = "webkit",
    .quic_cid_length = "webkit",
    .quic_initial_packet_number = 1,
    .quic_shared_packet_number = true,
    .tls_grease_sigalgs = true,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .http_headers = {
      "sec-ch-ua: \"Chromium\";v=\"154\", \"Google Chrome\";v=\"154\", \"Not A(Brand\";v=\"99\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"macOS\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br, zstd",
      "Accept-Language: en-US,en;q=0.9",
      "Priority: u=0, i",
    },
    .http3_headers = {
      "sec-ch-ua: \"Chromium\";v=\"154\", \"Google Chrome\";v=\"154\", \"Not A(Brand\";v=\"99\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"macOS\"",
      "upgrade-insecure-requests: 1",
      "user-agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36",
      "accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "sec-fetch-site: none",
      "sec-fetch-mode: navigate",
      "sec-fetch-user: ?1",
      "sec-fetch-dest: document",
      "accept-encoding: gzip, deflate, br, zstd",
      "accept-language: en-US,en;q=0.9",
      "priority: u=0, i",
    },
  },
  {
    .target = "chrome99",
    .alias = "chrome99",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "ECDHE-ECDSA-AES128-GCM-SHA256:"
      "ECDHE-RSA-AES128-GCM-SHA256:"
      "ECDHE-ECDSA-AES256-GCM-SHA384:"
      "ECDHE-RSA-AES256-GCM-SHA384:"
      "ECDHE-ECDSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-AES128-SHA:"
      "ECDHE-RSA-AES256-SHA:"
      "AES128-GCM-SHA256:"
      "AES256-GCM-SHA384:"
      "AES128-SHA:"
      "AES256-SHA",
    .npn = false,
    .alpn = true,
    .alps = true,
    .tls_session_ticket = true,
    .cert_compression = "brotli",
    .http_headers = {
      "sec-ch-ua: \" Not A;Brand\";v=\"99\", \"Chromium\";v=\"99\", \"Google Chrome\";v=\"99\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"Windows\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/99.0.4844.51 Safari/537.36",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br",
      "Accept-Language: en-US,en;q=0.9"
    },
    .http2_settings = "1:65536;3:1000;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,cookie",
    .form_boundary = "webkit",
  },
  {
    .target = "chrome99_android",
    .alias = "chrome99_android",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "ECDHE-ECDSA-AES128-GCM-SHA256:"
      "ECDHE-RSA-AES128-GCM-SHA256:"
      "ECDHE-ECDSA-AES256-GCM-SHA384:"
      "ECDHE-RSA-AES256-GCM-SHA384:"
      "ECDHE-ECDSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-AES128-SHA:"
      "ECDHE-RSA-AES256-SHA:"
      "AES128-GCM-SHA256:"
      "AES256-GCM-SHA384:"
      "AES128-SHA:"
      "AES256-SHA",
    .npn = false,
    .alpn = true,
    .alps = true,
    .tls_session_ticket = true,
    .cert_compression = "brotli",
    .http_headers = {
      "sec-ch-ua: \" Not A;Brand\";v=\"99\", \"Chromium\";v=\"99\", \"Google Chrome\";v=\"99\"",
      "sec-ch-ua-mobile: ?1",
      "sec-ch-ua-platform: \"Android\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Linux; Android 12; Pixel 6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/99.0.4844.58 Mobile Safari/537.36",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br",
      "Accept-Language: en-US,en;q=0.9"
    },
    .http2_settings = "1:65536;3:1000;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,cookie",
    .form_boundary = "webkit",
  },
  {
    .target = "edge101",
    .alias = "edge101",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "ECDHE-ECDSA-AES128-GCM-SHA256:"
      "ECDHE-RSA-AES128-GCM-SHA256:"
      "ECDHE-ECDSA-AES256-GCM-SHA384:"
      "ECDHE-RSA-AES256-GCM-SHA384:"
      "ECDHE-ECDSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-AES128-SHA:"
      "ECDHE-RSA-AES256-SHA:"
      "AES128-GCM-SHA256:"
      "AES256-GCM-SHA384:"
      "AES128-SHA:"
      "AES256-SHA",
    .npn = false,
    .alpn = true,
    .alps = true,
    .tls_session_ticket = true,
    .cert_compression = "brotli",
    .http_headers = {
      "sec-ch-ua: \" Not A;Brand\";v=\"99\", \"Chromium\";v=\"101\", \"Microsoft Edge\";v=\"101\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"Windows\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/101.0.4951.64 Safari/537.36 Edg/101.0.1210.47",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br",
      "Accept-Language: en-US,en;q=0.9"
    },
    .http2_settings = "1:65536;3:1000;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,cookie",
    .form_boundary = "webkit",
  },
  {
    .target = "edge99",
    .alias = "edge99",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "ECDHE-ECDSA-AES128-GCM-SHA256:"
      "ECDHE-RSA-AES128-GCM-SHA256:"
      "ECDHE-ECDSA-AES256-GCM-SHA384:"
      "ECDHE-RSA-AES256-GCM-SHA384:"
      "ECDHE-ECDSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-CHACHA20-POLY1305:"
      "ECDHE-RSA-AES128-SHA:"
      "ECDHE-RSA-AES256-SHA:"
      "AES128-GCM-SHA256:"
      "AES256-GCM-SHA384:"
      "AES128-SHA:"
      "AES256-SHA",
    .npn = false,
    .alpn = true,
    .alps = true,
    .tls_session_ticket = true,
    .cert_compression = "brotli",
    .http_headers = {
      "sec-ch-ua: \" Not A;Brand\";v=\"99\", \"Chromium\";v=\"99\", \"Microsoft Edge\";v=\"99\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"Windows\"",
      "Upgrade-Insecure-Requests: 1",
      "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/99.0.4844.51 Safari/537.36 Edg/99.0.1150.30",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-User: ?1",
      "Sec-Fetch-Dest: document",
      "Accept-Encoding: gzip, deflate, br",
      "Accept-Language: en-US,en;q=0.9"
    },
    .http2_settings = "1:65536;3:1000;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .http_header_order_redirected =
      "host,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,"
      "sec-fetch-mode,sec-fetch-user,sec-fetch-dest,sec-ch-ua,"
      "sec-ch-ua-mobile,sec-ch-ua-platform,referer,accept-encoding,"
      "accept-language,cookie",
    .form_boundary = "webkit",
  },
  {
    .target = "firefox133",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_RSA_WITH_AES_256_CBC_SHA",
    .http_headers = {
      "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:133.0) Gecko/20100101 Firefox/133.0",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "Accept-Language: en-US,en;q=0.5",
      "Accept-Encoding: gzip, deflate, br, zstd",
      "Upgrade-Insecure-Requests: 1",
      "Sec-Fetch-Dest: document",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-User: ?1",
      "Priority: u=0, i",
      "Te: trailers"
    },
    .curves = "X25519MLKEM768:X25519:P-256:P-384:P-521:ffdhe2048:ffdhe3072",
    .sig_hash_algs =
      "ecdsa_secp256r1_sha256:"
      "ecdsa_secp384r1_sha384:"
      "ecdsa_secp521r1_sha512:"
      "rsa_pss_rsae_sha256:"
      "rsa_pss_rsae_sha384:"
      "rsa_pss_rsae_sha512:"
      "rsa_pkcs1_sha256:"
      "rsa_pkcs1_sha384:"
      "rsa_pkcs1_sha512:"
      "ecdsa_sha1:"
      "rsa_pkcs1_sha1",
    .alpn = true,
    .http2_settings = "1:65536;2:0;4:131072;5:16384",
    .http2_window_update = 12517377,
    .http2_pseudo_headers_order = "mpas",
    .http2_stream_exclusive = 0,
    .cert_compression = "zlib,brotli,zstd",
    .ws_cert_compression = "",
    .ech = "true",
    .tls_session_ticket = true,
    .ws_disable_session_ticket = true,
    .tls_extension_order = "0-23-65281-10-11-35-16-5-34-51-43-13-45-28-27-65037",
    .tls_delegated_credentials = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:ecdsa_sha1",
    .tls_record_size_limit = 16385,
    .tls_grease = false,
    .tls_signed_cert_timestamps = false,
    .tls_key_shares_limit = 3,
    .split_cookies = true,
    .form_boundary = "firefox",
  },
  {
    .target = "firefox135",
    .alias = "firefox135",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_RSA_WITH_AES_256_CBC_SHA",
    .http_headers = {
      "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:135.0) Gecko/20100101 Firefox/135.0",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "Accept-Language: en-US,en;q=0.5",
      "Accept-Encoding: gzip, deflate, br, zstd",
      "Upgrade-Insecure-Requests: 1",
      "Sec-Fetch-Dest: document",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-User: ?1",
      "Priority: u=0, i",
      "Te: trailers"
    },
    .curves = "X25519MLKEM768:X25519:P-256:P-384:P-521:ffdhe2048:ffdhe3072",
    .sig_hash_algs =
      "ecdsa_secp256r1_sha256:"
      "ecdsa_secp384r1_sha384:"
      "ecdsa_secp521r1_sha512:"
      "rsa_pss_rsae_sha256:"
      "rsa_pss_rsae_sha384:"
      "rsa_pss_rsae_sha512:"
      "rsa_pkcs1_sha256:"
      "rsa_pkcs1_sha384:"
      "rsa_pkcs1_sha512:"
      "ecdsa_sha1:"
      "rsa_pkcs1_sha1",
    .alpn = true,
    .http2_settings = "1:65536;2:0;4:131072;5:16384",
    .http2_window_update = 12517377,
    .http2_pseudo_headers_order = "mpas",
    .http2_stream_exclusive = 0,
    .cert_compression = "zlib,brotli,zstd",
    .ws_cert_compression = "",
    .ech = "true",
    .tls_session_ticket = true,
    .ws_disable_session_ticket = true,
    .tls_extension_order = "0-23-65281-10-11-35-16-5-34-18-51-43-13-45-28-27-65037",
    .tls_delegated_credentials = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:ecdsa_sha1",
    .tls_record_size_limit = 16385,
    .tls_grease = false,
    .tls_signed_cert_timestamps = true,
    .tls_key_shares_limit = 3,
    .split_cookies = true,
    .form_boundary = "firefox",
  },
  {
    .target = "firefox144",
    .alias = "firefox144",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_RSA_WITH_AES_256_CBC_SHA",
    .http_headers = {
      "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:144.0) Gecko/20100101 Firefox/144.0",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "Accept-Language: en-US,en;q=0.5",
      "Accept-Encoding: gzip, deflate, br, zstd",
      "Upgrade-Insecure-Requests: 1",
      "Sec-Fetch-Dest: document",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-User: ?1",
      "Priority: u=0, i",
      "Te: trailers"
    },
    .curves = "X25519MLKEM768:X25519:P-256:P-384:P-521:ffdhe2048:ffdhe3072",
    .sig_hash_algs =
      "ecdsa_secp256r1_sha256:"
      "ecdsa_secp384r1_sha384:"
      "ecdsa_secp521r1_sha512:"
      "rsa_pss_rsae_sha256:"
      "rsa_pss_rsae_sha384:"
      "rsa_pss_rsae_sha512:"
      "rsa_pkcs1_sha256:"
      "rsa_pkcs1_sha384:"
      "rsa_pkcs1_sha512:"
      "ecdsa_sha1:"
      "rsa_pkcs1_sha1",
    .alpn = true,
    .http2_settings = "1:65536;2:0;4:131072;5:16384",
    .http2_window_update = 12517377,
    .http2_pseudo_headers_order = "mpas",
    .http2_stream_exclusive = 0,
    .http2_stream_weight = 42,
    .cert_compression = "zlib,brotli,zstd",
    .ws_cert_compression = "",
    .ech = "true",
    .tls_session_ticket = true,
    .ws_disable_session_ticket = true,
    .tls_extension_order = "0-23-65281-10-11-35-16-5-34-18-51-43-13-45-28-27-65037",
    .tls_delegated_credentials = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:ecdsa_sha1",
    .tls_record_size_limit = 16385,
    .tls_grease = false,
    .tls_signed_cert_timestamps = true,
    .tls_key_shares_limit = 3,
    .split_cookies = true,
    .form_boundary = "firefox",
  },
  {
    .target = "firefox147",
    .alias = "firefox147",
    .quic_initial_packet_number = -1,
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_RSA_WITH_AES_256_CBC_SHA",
    .http_headers = {
      "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:147.0) Gecko/20100101 Firefox/147.0",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "Accept-Language: en-US,en;q=0.9",
      "Accept-Encoding: gzip, deflate, br, zstd",
      "Upgrade-Insecure-Requests: 1",
      "Sec-Fetch-Dest: document",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-User: ?1",
      "Priority: u=0, i",
      "Te: trailers"
    },
    .curves = "X25519MLKEM768:X25519:P-256:P-384:P-521:ffdhe2048:ffdhe3072",
    .sig_hash_algs =
      "ecdsa_secp256r1_sha256:"
      "ecdsa_secp384r1_sha384:"
      "ecdsa_secp521r1_sha512:"
      "rsa_pss_rsae_sha256:"
      "rsa_pss_rsae_sha384:"
      "rsa_pss_rsae_sha512:"
      "rsa_pkcs1_sha256:"
      "rsa_pkcs1_sha384:"
      "rsa_pkcs1_sha512:"
      "ecdsa_sha1:"
      "rsa_pkcs1_sha1",
    .alpn = true,
    .http2_settings = "1:65536;2:0;4:131072;5:16384",
    .http2_window_update = 12517377,
    .http2_pseudo_headers_order = "mpas",
    .http2_stream_exclusive = 0,
    .http2_stream_weight = 42,
    .http3_settings = "1:65536;7:20;727725890:0;16765559:1;51:1;8:1",
    .http3_pseudo_headers_order = "msap",
    .quic_cid_length = "firefox",
    .quic_transport_parameters = "1:30000;4:25165824;5:12582912;6:1048576;7:1048576;8:100;9:100;11:20;14:8;15:AUTO;17:1@GREASE,1;GREASE;32:65535",
    .http3_tls_extension_order = "28-51-27-13-34-10-45-16-65281-23-5-0-43-57-65037",
    .cert_compression = "zlib,brotli,zstd",
    .ws_cert_compression = "",
    .ech = "true",
    .tls_session_ticket = true,
    .ws_disable_session_ticket = true,
    .tls_extension_order = "0-23-65281-10-11-35-16-5-34-18-51-43-13-45-28-27-65037",
    .tls_delegated_credentials = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:ecdsa_sha1",
    .tls_record_size_limit = 16385,
    .tls_grease = false,
    .tls_signed_cert_timestamps = true,
    .tls_key_shares_limit = 3,
    .split_cookies = true,
    .form_boundary = "firefox",
  },
  {
    .target = "firefox153",
    .alias = "firefox153",
    .ciphers = "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .curves = "X25519MLKEM768:X25519:P-256:P-384:P-521:ffdhe2048:ffdhe3072",
    .sig_hash_algs = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512:ecdsa_sha1:rsa_pkcs1_sha1",
    .cert_compression = "zlib,brotli,zstd",
    .tls_delegated_credentials = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:ecdsa_sha1",
    .alpn = true,
    .alps = false,
    .ech = "true",
    .http_header_order = "user-agent,accept,accept-language,accept-encoding,referer,sec-fetch-dest,sec-fetch-mode,sec-fetch-site,priority,te,cookie",
    .tls_session_ticket = true,
    .tls_permute_extensions = false,
    .tls_grease = false,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_record_size_limit = 16385,
    .tls_key_shares_limit = 3,
    .tls_extension_order = "0-23-65281-10-11-35-16-5-34-18-51-43-13-45-28-27-65037",
    .http2_settings = "1:65536;2:0;4:131072;5:16384",
    .http2_window_update = 12517377,
    .http2_pseudo_headers_order = "mpas",
    .http2_no_priority = false,
    .split_cookies = true,
    .form_boundary = "firefox",
    .http2_stream_weight = 22,
    .http2_stream_exclusive = 0,
    .http_headers = {
      "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:153.0) Gecko/20100101 Firefox/153.0",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "Accept-Language: en-US,en;q=0.9",
      "Accept-Encoding: gzip, deflate, br, zstd",
      "Sec-Fetch-Dest: document",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-Site: same-origin",
      "Priority: u=4",
      "TE: trailers",
    },
  },
  {
    .target = "firefox154",
    .alias = "firefox154",
    .ciphers = "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .curves = "X25519MLKEM768:X25519:P-256:P-384:P-521:ffdhe2048:ffdhe3072",
    .sig_hash_algs = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512:ecdsa_sha1:rsa_pkcs1_sha1",
    .cert_compression = "zlib,brotli,zstd",
    .tls_delegated_credentials = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:ecdsa_sha1",
    .alpn = true,
    .alps = false,
    .ech = "true",
    .http_header_order = "user-agent,accept,accept-language,accept-encoding,referer,upgrade-insecure-requests,sec-fetch-dest,sec-fetch-mode,sec-fetch-site,sec-fetch-user,priority,te,cookie",
    .tls_session_ticket = true,
    .tls_permute_extensions = false,
    .tls_grease = false,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_record_size_limit = 16385,
    .tls_key_shares_limit = 3,
    .tls_extension_order = "0-23-65281-10-11-35-16-5-34-18-51-43-13-45-28-27-65037",
    .http2_settings = "1:65536;2:0;4:131072;5:16384",
    .http2_window_update = 12517377,
    .http2_pseudo_headers_order = "mpas",
    .http2_no_priority = false,
    .split_cookies = true,
    .form_boundary = "firefox",
    .http2_stream_weight = 42,
    .http2_stream_exclusive = 0,
    .http_headers = {
      "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:154.0) Gecko/20100101 Firefox/154.0",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "Accept-Language: en-US,en;q=0.9",
      "Accept-Encoding: gzip, deflate, br, zstd",
      "Upgrade-Insecure-Requests: 1",
      "Sec-Fetch-Dest: document",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-Site: same-origin",
      "Sec-Fetch-User: ?1",
      "Priority: u=0, i",
      "TE: trailers",
    },
  },
  {
    .target = "firefox155",
    .alias = "firefox155",
    .ciphers = "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .curves = "X25519MLKEM768:X25519:P-256:P-384:P-521:ffdhe2048:ffdhe3072",
    .sig_hash_algs = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512:ecdsa_sha1:rsa_pkcs1_sha1",
    .cert_compression = "zlib,brotli,zstd",
    .tls_delegated_credentials = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:ecdsa_sha1",
    .tls_trust_anchors = NULL,
    .alpn = true,
    .alps = false,
    .ech = "true",
    .http_header_order = "user-agent,accept,accept-language,accept-encoding,referer,sec-fetch-dest,sec-fetch-mode,sec-fetch-site,priority,te,cookie",
    .tls_session_ticket = true,
    .tls_permute_extensions = false,
    .tls_grease = false,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_record_size_limit = 16385,
    .tls_key_shares_limit = 3,
    .tls_extension_order = "0-23-65281-10-11-35-16-5-34-18-51-43-13-45-28-27-65037",
    .http2_settings = "1:65536;2:0;4:131072;5:16384",
    .http2_window_update = 12517377,
    .http2_pseudo_headers_order = "mpas",
    .http2_no_priority = false,
    .split_cookies = true,
    .form_boundary = "firefox",
    .http2_stream_weight = 22,
    .http2_stream_exclusive = 0,
    .http_headers = {
      "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:155.0) Gecko/20100101 Firefox/155.0",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "Accept-Language: en-US,en;q=0.9",
      "Accept-Encoding: gzip, deflate, br, zstd",
      "Sec-Fetch-Dest: document",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-Site: same-origin",
      "Priority: u=4",
      "TE: trailers",
    },
  },
  {
    .target = "firefox160",
    .alias = "firefox160",
    .ciphers = "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .curves = "X25519MLKEM768:X25519:P-256:P-384:P-521",
    .sig_hash_algs = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512:ecdsa_sha1:rsa_pkcs1_sha1",
    .cert_compression = "zlib,brotli,zstd",
    .tls_delegated_credentials = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:ecdsa_sha1",
    .tls_trust_anchors = NULL,
    .alpn = true,
    .alps = false,
    .ech = "true",
    .http_header_order = "user-agent,accept,accept-language,accept-encoding,referer,upgrade-insecure-requests,sec-fetch-dest,sec-fetch-mode,sec-fetch-site,sec-fetch-user,priority,te,cookie",
    .tls_session_ticket = true,
    .tls_permute_extensions = false,
    .tls_grease = false,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_record_size_limit = 16385,
    .tls_key_shares_limit = 3,
    .tls_extension_order = "0-23-65281-10-11-35-16-5-34-18-51-43-13-45-28-27-65037",
    .http2_settings = "1:65536;2:0;4:131072;5:16384",
    .http2_window_update = 12517377,
    .http2_pseudo_headers_order = "mpas",
    .http2_no_priority = false,
    .split_cookies = true,
    .form_boundary = "firefox",
    .tls_trust_anchors_permute = false,
    .http2_stream_weight = 42,
    .http2_stream_exclusive = 0,
    .http_headers = {
      "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:160.0) Gecko/20100101 Firefox/160.0",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "Accept-Language: en-US,en;q=0.9",
      "Accept-Encoding: gzip, deflate, br, zstd",
      "Upgrade-Insecure-Requests: 1",
      "Sec-Fetch-Dest: document",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-Site: same-origin",
      "Sec-Fetch-User: ?1",
      "Priority: u=0, i",
      "TE: trailers",
    },
  },
  {
    .target = "okhttp4_android",
    .alias = "okhttp4", /* not working */
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_0 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA:"
      "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    .curves = "X25519:P-256:P-384:P-521",
    .sig_hash_algs =
      "ecdsa_secp256r1_sha256:"
      "rsa_pss_rsae_sha256:"
      "rsa_pkcs1_sha256:"
      "ecdsa_secp384r1_sha384:"
      "ecdsa_sha1:"
      "rsa_pss_rsae_sha384:"
      "rsa_pss_rsae_sha384:"
      "rsa_pkcs1_sha384:"
      "rsa_pss_rsae_sha512:"
      "rsa_pkcs1_sha512:"
      "rsa_pkcs1_sha1",
    .npn = false,
    .alpn = true,
    .alps = false,
    .tls_session_ticket = false,
    .cert_compression = "zlib",
    .http_headers = {
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "Sec-Fetch-Site: none",
      "Accept-Encoding: gzip, deflate, br",
      "Sec-Fetch-Mode: navigate",
      "user-agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
      "Accept-Language: en-US,en;q=0.9",
      "Sec-Fetch-Dest: document"
    },
    .http2_settings = "2:0;4:4194304;3:100",
    .http2_window_update = 10485760,
    .http2_pseudo_headers_order = "mspa",
    .http2_stream_weight = 255,
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
  },
  {
    .target = "safari153",
    .alias = "safari15_3",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_0 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384:"
      "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256:"
      "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_RSA_WITH_AES_256_CBC_SHA256:"
      "TLS_RSA_WITH_AES_128_CBC_SHA256:"
      "TLS_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA:"
      "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    .curves = "X25519:P-256:P-384:P-521",
    .sig_hash_algs =
      "ecdsa_secp256r1_sha256:"
      "rsa_pss_rsae_sha256:"
      "rsa_pkcs1_sha256:"
      "ecdsa_secp384r1_sha384:"
      "ecdsa_sha1:"
      "rsa_pss_rsae_sha384:"
      "rsa_pss_rsae_sha384:"
      "rsa_pkcs1_sha384:"
      "rsa_pss_rsae_sha512:"
      "rsa_pkcs1_sha512:"
      "rsa_pkcs1_sha1",
    .npn = false,
    .alpn = true,
    .alps = false,
    .tls_session_ticket = false,
    .http_headers = {
      "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.3 Safari/605.1.15",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "Accept-Language: en-us",
      "Accept-Encoding: gzip, deflate, br"
    },
    .http2_settings = "4:4194304;3:100",
    .http2_window_update = 10485760,
    .http2_pseudo_headers_order = "mspa",
    .http2_stream_weight = 255,
    .http2_stream_exclusive = 0,
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .form_boundary = "webkit",
  },
  {
    .target = "safari155",
    .alias = "safari15_5",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_0 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA:"
      "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    .curves = "X25519:P-256:P-384:P-521",
    .sig_hash_algs =
      "ecdsa_secp256r1_sha256:"
      "rsa_pss_rsae_sha256:"
      "rsa_pkcs1_sha256:"
      "ecdsa_secp384r1_sha384:"
      "ecdsa_sha1:"
      "rsa_pss_rsae_sha384:"
      "rsa_pss_rsae_sha384:"
      "rsa_pkcs1_sha384:"
      "rsa_pss_rsae_sha512:"
      "rsa_pkcs1_sha512:"
      "rsa_pkcs1_sha1",
    .npn = false,
    .alpn = true,
    .alps = false,
    .tls_session_ticket = false,
    .cert_compression = "zlib",
    .http_headers = {
      "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.5 Safari/605.1.15",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "Accept-Language: en-GB,en-US;q=0.9,en;q=0.8",
      "Accept-Encoding: gzip, deflate, br"
    },
    .http2_settings = "4:4194304;3:100",
    .http2_window_update = 10485760,
    .http2_pseudo_headers_order = "mspa",
    .http2_stream_weight = 255,
    .http2_stream_exclusive = 0,
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .form_boundary = "webkit",
  },
  {
    .target = "safari170",
    .alias = "safari17_0",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_0 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA:"
      "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    .curves = "X25519:P-256:P-384:P-521",
    .sig_hash_algs =
      "ecdsa_secp256r1_sha256:"
      "rsa_pss_rsae_sha256:"
      "rsa_pkcs1_sha256:"
      "ecdsa_secp384r1_sha384:"
      "ecdsa_sha1:"
      "rsa_pss_rsae_sha384:"
      "rsa_pss_rsae_sha384:"
      "rsa_pkcs1_sha384:"
      "rsa_pss_rsae_sha512:"
      "rsa_pkcs1_sha512:"
      "rsa_pkcs1_sha1",
    .npn = false,
    .alpn = true,
    .alps = false,
    .tls_session_ticket = false,
    .cert_compression = "zlib",
    .http_headers = {
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "Sec-Fetch-Site: none",
      "Accept-Encoding: gzip, deflate, br",
      "Sec-Fetch-Mode: navigate",
      "user-agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
      "Accept-Language: en-US,en;q=0.9",
      "Sec-Fetch-Dest: document"
    },
    .http2_settings = "2:0;4:4194304;3:100",
    .http2_window_update = 10485760,
    .http2_pseudo_headers_order = "mspa",
    .http2_stream_weight = 255,
    .http2_stream_exclusive = 0,
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .form_boundary = "webkit",
  },
  {
    .target = "safari172_ios",
    .alias = "safari17_2_ios",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_0 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA:"
      "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    .curves = "X25519:P-256:P-384:P-521",
    .sig_hash_algs =
      "ecdsa_secp256r1_sha256:"
      "rsa_pss_rsae_sha256:"
      "rsa_pkcs1_sha256:"
      "ecdsa_secp384r1_sha384:"
      "ecdsa_sha1:"
      "rsa_pss_rsae_sha384:"
      "rsa_pss_rsae_sha384:"
      "rsa_pkcs1_sha384:"
      "rsa_pss_rsae_sha512:"
      "rsa_pkcs1_sha512:"
      "rsa_pkcs1_sha1",
    .npn = false,
    .alpn = true,
    .alps = false,
    .tls_session_ticket = false,
    .cert_compression = "zlib",
    .http_headers = {
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "Sec-Fetch-Site: none",
      "Accept-Encoding: gzip, deflate, br",
      "Sec-Fetch-Mode: navigate",
      "User-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
      "Accept-Language: en-US,en;q=0.9",
      "Sec-Fetch-Dest: document"
    },
    .http2_settings = "2:0;4:2097152;3:100",
    .http2_window_update = 10485760,
    .http2_pseudo_headers_order = "mspa",
    .http2_stream_weight = 255,
    .http2_stream_exclusive = 0,
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .form_boundary = "webkit",
  },
  {
    .target = "safari180",
    .alias = "safari18_0",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_0 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA:"
      "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    .curves = "X25519:P-256:P-384:P-521",
    .sig_hash_algs =
      "ecdsa_secp256r1_sha256:"
      "rsa_pss_rsae_sha256:"
      "rsa_pkcs1_sha256:"
      "ecdsa_secp384r1_sha384:"
      "rsa_pss_rsae_sha384:"
      "rsa_pss_rsae_sha384:"
      "rsa_pkcs1_sha384:"
      "rsa_pss_rsae_sha512:"
      "rsa_pkcs1_sha512:"
      "rsa_pkcs1_sha1",
    .npn = false,
    .alpn = true,
    .alps = false,
    .tls_session_ticket = false,
    .cert_compression = "zlib",
    .http_headers = {
      "sec-fetch-dest: document",
      "user-agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
      "accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "sec-fetch-site: none",
      "sec-fetch-mode: navigate",
      "accept-language: en-US,en;q=0.9",
      "priority: u=0, i",
      "accept-encoding: gzip, deflate, br"
    },
    .http2_settings = "2:0;3:100;4:2097152;8:1;9:1",
    .http2_window_update = 10420225,
    .http2_pseudo_headers_order = "msap",
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 0,
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .form_boundary = "webkit",
  },
  {
    .target = "safari180_ios",
    .alias = "safari18_0_ios",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_0 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA:"
      "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    .curves = "X25519:P-256:P-384:P-521",
    .sig_hash_algs =
      "ecdsa_secp256r1_sha256:"
      "rsa_pss_rsae_sha256:"
      "rsa_pkcs1_sha256:"
      "ecdsa_secp384r1_sha384:"
      "rsa_pss_rsae_sha384:"
      "rsa_pss_rsae_sha384:"
      "rsa_pkcs1_sha384:"
      "rsa_pss_rsae_sha512:"
      "rsa_pkcs1_sha512:"
      "rsa_pkcs1_sha1",
    .npn = false,
    .alpn = true,
    .alps = false,
    .tls_session_ticket = false,
    .cert_compression = "zlib",
    .http_headers = {
      "sec-fetch-dest: document",
      "user-agent: Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
      "accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "sec-fetch-site: none",
      "sec-fetch-mode: navigate",
      "accept-language: en-US,en;q=0.9",
      "priority: u=0, i",
      "accept-encoding: gzip, deflate, br"
    },
    .http2_settings = "2:0;3:100;4:2097152;8:1;9:1",
    .http2_window_update = 10420225,
    .http2_pseudo_headers_order = "msap",
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 0,
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .form_boundary = "webkit",
  },
  {
    .target = "safari184",
    .alias = "safari18_4",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_0 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA:"
      "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    .curves = "X25519:P-256:P-384:P-521",
    .sig_hash_algs =
      "ecdsa_secp256r1_sha256:"
      "rsa_pss_rsae_sha256:"
      "rsa_pkcs1_sha256:"
      "ecdsa_secp384r1_sha384:"
      "rsa_pss_rsae_sha384:"
      "rsa_pss_rsae_sha384:"
      "rsa_pkcs1_sha384:"
      "rsa_pss_rsae_sha512:"
      "rsa_pkcs1_sha512:"
      "rsa_pkcs1_sha1",
    .npn = false,
    .alpn = true,
    .alps = false,
    .tls_session_ticket = false,
    .cert_compression = "zlib",
    .http_headers = {
      "sec-fetch-dest: document",
      "user-agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Safari/605.1.15",
      "accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "sec-fetch-site: none",
      "sec-fetch-mode: navigate",
      "accept-language: en-US,en;q=0.9",
      "priority: u=0, i",
      "accept-encoding: gzip, deflate, br"
    },
    .http2_settings = "2:0;3:100;4:2097152;9:1",
    .http2_window_update = 10420225,
    .http2_pseudo_headers_order = "msap",
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 0,
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .form_boundary = "webkit",
  },
  {
    .target = "safari184_ios",
    .alias = "safari18_4_ios",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_0 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA:"
      "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    .curves = "X25519:P-256:P-384:P-521",
    .sig_hash_algs =
      "ecdsa_secp256r1_sha256:"
      "rsa_pss_rsae_sha256:"
      "rsa_pkcs1_sha256:"
      "ecdsa_secp384r1_sha384:"
      "rsa_pss_rsae_sha384:"
      "rsa_pss_rsae_sha384:"
      "rsa_pkcs1_sha384:"
      "rsa_pss_rsae_sha512:"
      "rsa_pkcs1_sha512:"
      "rsa_pkcs1_sha1",
    .npn = false,
    .alpn = true,
    .alps = false,
    .tls_session_ticket = false,
    .cert_compression = "zlib",
    .http_headers = {
      "sec-fetch-dest: document",
      "user-agent: Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Mobile/15E148 Safari/604.1",
      "accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "sec-fetch-site: none",
      "sec-fetch-mode: navigate",
      "accept-language: en-US,en;q=0.9",
      "priority: u=0, i",
      "accept-encoding: gzip, deflate, br"
    },
    .http2_settings = "2:0;3:100;4:2097152;9:1",
    .http2_window_update = 10420225,
    .http2_pseudo_headers_order = "msap",
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 0,
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .form_boundary = "webkit",
  },
  {
    .target = "safari260",
    .alias = "safari26_0",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "TLS_AES_128_GCM_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA:"
      "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    .curves = "X25519MLKEM768:X25519:P-256:P-384:P-521",
    .sig_hash_algs =
      "ecdsa_secp256r1_sha256:"
      "rsa_pss_rsae_sha256:"
      "rsa_pkcs1_sha256:"
      "ecdsa_secp384r1_sha384:"
      "rsa_pss_rsae_sha384:"
      "rsa_pss_rsae_sha384:"
      "rsa_pkcs1_sha384:"
      "rsa_pss_rsae_sha512:"
      "rsa_pkcs1_sha512:"
      "rsa_pkcs1_sha1",
    .npn = false,
    .alpn = true,
    .alps = false,
    .cert_compression = "zlib",
    .http_headers = {
      "sec-fetch-dest: document",
      "user-agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15",
      "accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "sec-fetch-site: none",
      "sec-fetch-mode: navigate",
      "accept-language: en-US,en;q=0.9",
      "priority: u=0, i",
      "accept-encoding: gzip, deflate, br, zstd"
    },
    .http2_settings = "2:0;3:100;4:2097152;9:1",
    .http2_window_update = 10420225,
    .http2_pseudo_headers_order = "msap",
    .http2_no_priority = true,
    .tls_session_ticket = true,
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .form_boundary = "webkit",
  },
  {
    .target = "safari2601",
    .alias = "safari26_0_1",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "TLS_AES_128_GCM_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA:"
      "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    .curves = "X25519MLKEM768:X25519:P-256:P-384:P-521",
    .sig_hash_algs =
      "ecdsa_secp256r1_sha256:"
      "rsa_pss_rsae_sha256:"
      "rsa_pkcs1_sha256:"
      "ecdsa_secp384r1_sha384:"
      "rsa_pss_rsae_sha384:"
      "rsa_pss_rsae_sha384:"
      "rsa_pkcs1_sha384:"
      "rsa_pss_rsae_sha512:"
      "rsa_pkcs1_sha512:"
      "rsa_pkcs1_sha1",
    .npn = false,
    .alpn = true,
    .alps = false,
    .cert_compression = "zlib",
    .http_headers = {
      "sec-fetch-dest: document",
      "user-agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0.1 Safari/605.1.15",
      "accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "sec-fetch-site: none",
      "sec-fetch-mode: navigate",
      "accept-language: en-US,en;q=0.9",
      "priority: u=0, i",
      "accept-encoding: gzip, deflate, br"
    },
    .http2_settings = "2:0;3:100;4:2097152;9:1",
    .http2_window_update = 10420225,
    .http2_pseudo_headers_order = "msap",
    .http2_no_priority = true,
    .tls_session_ticket = false,
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .form_boundary = "webkit",
  },
  {
    .target = "safari260_ios",
    .alias = "safari26_0_ios",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA:"
      "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    .curves = "X25519:P-256:P-384:P-521",
    .sig_hash_algs =
      "ecdsa_secp256r1_sha256:"
      "rsa_pss_rsae_sha256:"
      "rsa_pkcs1_sha256:"
      "ecdsa_secp384r1_sha384:"
      "rsa_pss_rsae_sha384:"
      "rsa_pss_rsae_sha384:"
      "rsa_pkcs1_sha384:"
      "rsa_pss_rsae_sha512:"
      "rsa_pkcs1_sha512:"
      "rsa_pkcs1_sha1",
    .npn = false,
    .alpn = true,
    .alps = false,
    .cert_compression = "zlib",
    .http_headers = {
      "sec-fetch-dest: document",
      "user-agent: Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1",
      "accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "sec-fetch-site: none",
      "sec-fetch-mode: navigate",
      "accept-language: en-US,en;q=0.9",
      "priority: u=0, i",
      "accept-encoding: gzip, deflate, br, zstd"
    },
    .http2_settings = "2:0;3:100;4:2097152;9:1",
    .http2_window_update = 10420225,
    .http2_pseudo_headers_order = "msap",
    .http2_no_priority = true,
    .tls_session_ticket = true,
    .tls_extension_order = NULL,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_grease = true,
    .split_cookies = true,
    .form_boundary = "webkit",
  },
  {
    .target = "safari270",
    .alias = "safari270",
    .ciphers = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-SHA:ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES256-SHA:ECDHE-RSA-AES128-SHA:AES256-GCM-SHA384:AES128-GCM-SHA256:AES256-SHA:AES128-SHA:ECDHE-ECDSA-DES-CBC3-SHA:ECDHE-RSA-DES-CBC3-SHA:DES-CBC3-SHA",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .curves = "X25519MLKEM768:X25519:P-256:P-384:P-521",
    .http3_curves = "X25519:P-256:P-384:P-521",
    .sig_hash_algs = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512:rsa_pkcs1_sha1",
    .cert_compression = "zlib",
    .tls_delegated_credentials = NULL,
    .tls_trust_anchors = NULL,
    .alpn = true,
    .alps = false,
    .ech = NULL,
    .http_header_order = "sec-fetch-dest,user-agent,accept,referer,sec-fetch-site,sec-fetch-mode,accept-language,priority,accept-encoding,cookie",
    .http3_http_header_order = "sec-fetch-dest,user-agent,accept,referer,sec-fetch-site,sec-fetch-mode,accept-language,priority,accept-encoding,cookie",
    .tls_session_ticket = false,
    .tls_permute_extensions = false,
    .tls_grease = true,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_record_size_limit = 0,
    .tls_key_shares_limit = 2,
    .tls_extension_order = "0-23-65281-10-11-16-5-13-18-51-45-43-27",
    .http2_settings = "2:0;3:100;4:2097152;9:1",
    .http2_window_update = 10420225,
    .http2_pseudo_headers_order = "msap",
    .http2_no_priority = true,
    .http3_settings = "1:16383;7:100;GREASE",
    .http3_pseudo_headers_order = "msap",
    .http3_tls_extension_order = "0-10-16-5-13-18-51-45-43-57-27",
    .quic_transport_parameters = "9:8;14:64;15:AUTO;1:300000;4:16777216;5:2097152;6:2097152;7:2097152",
    .split_cookies = true,
    .http_header_order_redirected =
      "accept,referer,sec-fetch-site,sec-fetch-mode,user-agent,"
      "accept-language,sec-fetch-dest,priority,accept-encoding,cookie",
    .form_boundary = "webkit",
    .http2_stream_weight = 0,
    .http2_stream_exclusive = 0,
    .http_headers = {
      "sec-fetch-dest: document",
      "user-agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Safari/605.1.15",
      "accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "sec-fetch-site: same-origin",
      "sec-fetch-mode: navigate",
      "accept-language: en-US,en;q=0.9",
      "priority: u=0, i",
      "accept-encoding: gzip, deflate, br, zstd",
    },
    .http3_headers = {
      "sec-fetch-dest: document",
      "user-agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Safari/605.1.15",
      "accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "sec-fetch-site: same-origin",
      "sec-fetch-mode: navigate",
      "accept-language: en-US,en;q=0.9",
      "priority: u=0, i",
      "accept-encoding: gzip, deflate, br, zstd",
    },
  },
  {
    .target = "safari270_ios",
    .alias = "safari270_ios",
    .ciphers = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-SHA:ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES256-SHA:ECDHE-RSA-AES128-SHA:AES256-GCM-SHA384:AES128-GCM-SHA256:AES256-SHA:AES128-SHA:ECDHE-ECDSA-DES-CBC3-SHA:ECDHE-RSA-DES-CBC3-SHA:DES-CBC3-SHA",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .curves = "X25519MLKEM768:X25519:P-256:P-384:P-521",
    .http3_curves = "X25519MLKEM768:X25519:P-256:P-384:P-521",
    .sig_hash_algs = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512:rsa_pkcs1_sha1",
    .cert_compression = "zlib",
    .tls_delegated_credentials = NULL,
    .tls_trust_anchors = NULL,
    .alpn = true,
    .alps = false,
    .ech = NULL,
    .http_header_order = "sec-fetch-dest,user-agent,accept,referer,sec-fetch-site,sec-fetch-mode,accept-language,priority,accept-encoding,upgrade-insecure-requests,cookie",
    .http3_http_header_order = "user-agent,accept,referer,accept-language,priority,accept-encoding,cookie",
    .tls_session_ticket = false,
    .tls_permute_extensions = false,
    .tls_grease = true,
    .tls_use_new_alps_codepoint = false,
    .tls_signed_cert_timestamps = true,
    .tls_record_size_limit = 0,
    .tls_key_shares_limit = 2,
    .tls_extension_order = "0-23-65281-10-11-16-5-13-18-51-45-43-27",
    .http2_settings = "2:0;3:100;4:2097152;9:1",
    .http2_window_update = 10420225,
    .http2_pseudo_headers_order = "msap",
    .http2_no_priority = true,
    .http3_settings = "1:16383;7:100;GREASE",
    .http3_pseudo_headers_order = "msap",
    .http3_tls_extension_order = "0-10-16-5-13-18-51-45-43-57-27",
    .quic_transport_parameters = "9:8;14:64;15:AUTO;4:16777216;5:2097152;6:2097152;7:2097152;4278716424:0x09",
    .split_cookies = true,
    .form_boundary = "webkit",
    .http2_stream_weight = 0,
    .http2_stream_exclusive = 0,
    .http_headers = {
      "sec-fetch-dest: document",
      "user-agent: Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Mobile/15E148 Safari/604.1",
      "accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "sec-fetch-site: same-origin",
      "sec-fetch-mode: navigate",
      "accept-language: en-US,en;q=0.9",
      "priority: u=0, i",
      "accept-encoding: gzip, deflate, br, zstd",
      "upgrade-insecure-requests: 1",
    },
    .http3_headers = {
      "user-agent: Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Mobile/15E148 Safari/604.1",
      "accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "accept-language: en-US,en;q=0.9",
      "priority: u=3",
      "accept-encoding: gzip, deflate, br",
    },
  },
  {
    .target = "tor145",  // tor 14.5, based on firefox 128
    .alias = "tor145",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    .ciphers =
      "TLS_AES_128_GCM_SHA256:"
      "TLS_CHACHA20_POLY1305_SHA256:"
      "TLS_AES_256_GCM_SHA384:"
      "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:"
      "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:"
      "TLS_RSA_WITH_AES_128_GCM_SHA256:"
      "TLS_RSA_WITH_AES_256_GCM_SHA384:"
      "TLS_RSA_WITH_AES_128_CBC_SHA:"
      "TLS_RSA_WITH_AES_256_CBC_SHA",
    .http_headers = {
      "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:128.0) Gecko/20100101 Firefox/128.0",
      "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "Accept-Language: en-US,en;q=0.5",
      "Accept-Encoding: gzip, deflate, br, zstd",
      "Sec-GPC: 1",
      "Upgrade-Insecure-Requests: 1",
      "Sec-Fetch-Dest: document",
      "Sec-Fetch-Mode: navigate",
      "Sec-Fetch-Site: none",
      "Sec-Fetch-User: ?1",
      "Priority: u=0, i",
      "Te: trailers"
    },
    .curves = "X25519:P-256:P-384:P-521:ffdhe2048:ffdhe3072",
    .sig_hash_algs =
      "ecdsa_secp256r1_sha256:"
      "ecdsa_secp384r1_sha384:"
      "ecdsa_secp521r1_sha512:"
      "rsa_pss_rsae_sha256:"
      "rsa_pss_rsae_sha384:"
      "rsa_pss_rsae_sha512:"
      "rsa_pkcs1_sha256:"
      "rsa_pkcs1_sha384:"
      "rsa_pkcs1_sha512:"
      "ecdsa_sha1:"
      "rsa_pkcs1_sha1",
    .alpn = true,
    .http2_settings = "1:65536;2:0;4:131072;5:16384",
    .http2_window_update = 12517377,
    .http2_pseudo_headers_order = "mpas",
    .http2_stream_exclusive = 0,
    .http2_stream_weight = 42,
    .cert_compression = "zlib,brotli,zstd",
    .ech = "true",
    .tls_session_ticket = true,
    .tls_extension_order = "0-23-65281-10-11-16-5-34-51-43-13-28-65037",
    .tls_delegated_credentials = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:ecdsa_sha1",
    .tls_record_size_limit = 16385,
    .tls_grease = false,
    .tls_signed_cert_timestamps = true,
    .tls_key_shares_limit = 2,
    .split_cookies = true,
    .form_boundary = "firefox",
  }

};

const size_t num_impersonations = sizeof(impersonations) / sizeof(impersonations[0]);
