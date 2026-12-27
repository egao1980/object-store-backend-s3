(defsystem "object-store-backend-s3"
  :version "0.6.2"
  :description "S3 / MinIO backend for object-store-protocol (SigV4; injectable HTTP)"
  :author "Nikolai Matiushev"
  :license "MIT"
  :depends-on ("object-store-protocol"
               (:version "encoding-protocol" "0.3.0")
               ;; SHA-256, HMAC-SHA256 (SigV4) and SHA-1 (the SSO token cache
               ;; name) built into crypto-protocol 0.8.0 (no backend; a
               ;; loaded one takes over)
               (:version "crypto-protocol" "0.8.0")
               "xml-protocol"
               "xml-backend-native"
               ;; the default http-fn (send-with-http-protocol)
               "http-protocol"
               ;; ~/.aws/credentials and ~/.aws/config: parse-ini reads them
               ;; as configparser does from 0.3.1 (cl-stack-config#10)
               (:version "cl-stack-config" "0.3.1")
               ;; the rest of the chain (#6): container / IMDS / STS JSON and
               ;; XML, credential_process, expiry times, loopback check
               (:version "json-protocol" "0.22.0") "process-protocol" "process-backend-uiop"
               (:version "datetime-protocol" "0.6.0")
               "ip-protocol" "quri"
               ;; the SSO token cache is created 0600 (cl-stack-pathlib#68)
               (:version "cl-stack-pathlib" "0.14.0"))
  :serial t
  :pathname "src"
  :components ((:file "package")
               (:file "hmac")
               (:file "sigv4")
               (:file "backend")
               (:file "credentials")
               (:file "providers")
               (:file "endpoint"))
  :in-order-to ((test-op (test-op "object-store-backend-s3/tests"))))

(defsystem "object-store-backend-s3/tests"
  :depends-on ("object-store-backend-s3" "http-protocol" (:version "rove" "0.15.1")
               (:version "rove-fixtures" "0.1.2")
               ;; the local stub for container / IMDS / STS (#6): a loopback
               ;; server, requests through http-backend-async
               "http-server-protocol" (:version "http-server-backend-hunchentoot" "0.6.0")
               (:version "http-backend-async" "0.5.2") "event-backend-libuv"
               "usocket" "quri" "json-protocol" "encoding-protocol" "datetime-protocol"
               "cl-stack-pathlib")
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:file "signing-test")
               (:file "sigv4-cases")
               (:file "sigv4-test")
               (:file "defaults-test")
               (:file "credentials-edge-test")
               (:file "profile-precedence-test")
               (:file "ini-compat-test")
               (:file "botocore-profile-cases")
               (:file "profile-botocore-test")
               (:file "head-object-test")
               (:file "chain-stub")
               (:file "botocore-chain-cases")
               (:file "chain-botocore-test")
               (:file "refresh-test")
               (:file "sso-test")
               (:file "wire-safety-test")
               (:static-file "fixtures/gen-chain.py"))
  :perform (test-op (o c)
             (unless (symbol-call :rove :run c)
               (error "tests failed for ~A" (component-name c)))))
