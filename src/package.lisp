(defpackage #:object-store-backend-s3
  (:use #:cl #:object-store-protocol)
  (:export #:s3-backend
           #:make-s3-backend
           #:use-s3-backend
           #:s3-backend-endpoint
           #:s3-backend-region
           #:s3-backend-access-key
           #:s3-backend-secret-key
           #:s3-backend-bucket
           #:s3-backend-http-fn
           #:s3-backend-session-token
           #:s3-backend-profile

           ;; credentials (botocore chain) and the default http-fn
           #:s3-backend-credentials
           #:*s3-credential-providers*
           #:environment-credentials
           #:shared-credentials-file-credentials
           #:config-file-credentials
           #:assume-role-credentials
           #:web-identity-credentials
           #:sso-credentials
           #:*sso-token-refresh-seconds*
           #:credential-process-credentials
           #:container-credentials
           #:instance-metadata-credentials
           #:s3-backend-credential-expiry
           #:*container-credentials-host*
           #:*credential-retry-sleep*
           #:*advisory-refresh-seconds*
           #:*mandatory-refresh-seconds*
           #:s3-credential-error
           #:s3-credential-error-provider
           #:s3-credential-config-error
           #:s3-mfa-code-required
           #:s3-mfa-code-required-serial
           #:configured-endpoint-url
           #:default-s3-endpoint
           #:send-with-http-protocol

           #:octets-to-hex
           #:utf8-octets
           #:sha256
           #:hmac-sha256
           #:uri-encode

           #:canonical-request
           #:string-to-sign
           #:signing-key
           #:signature
           #:authorization-header
           #:sign-s3-request
           #:build-s3-request
           #:s3-http-request
           #:s3-http-request-p
           #:s3-http-request-method
           #:s3-http-request-url
           #:s3-http-request-headers
           #:s3-http-request-body
           #:s3-http-request-query
           #:s3-http-request-timeout
           #:s3-profile-not-found
           #:s3-profile-not-found-profile
           #:use-profile))

(in-package #:object-store-backend-s3)
