(defsystem "object-store-backend-s3"
  :version "0.3.1"
  :description "S3 / MinIO backend for object-store-protocol (SigV4; injectable HTTP)"
  :author "egao1980"
  :license "MIT"
  :depends-on ("object-store-protocol"
               (:version "encoding-protocol" "0.3.0")
               ;; SHA-256 and HMAC-SHA256 built into crypto-protocol 0.6.0
               ;; (no backend; a loaded one takes over)
               (:version "crypto-protocol" "0.6.0")
               "xml-protocol"
               "xml-backend-native"
               ;; the default http-fn (send-with-http-protocol)
               "http-protocol"
               ;; ~/.aws/credentials and ~/.aws/config: parse-ini reads them
               ;; as configparser does from 0.3.1 (cl-stack-config#10)
               (:version "cl-stack-config" "0.3.1"))
  :serial t
  :pathname "src"
  :components ((:file "package")
               (:file "hmac")
               (:file "sigv4")
               (:file "backend")
               (:file "credentials"))
  :in-order-to ((test-op (test-op "object-store-backend-s3/tests"))))

(defsystem "object-store-backend-s3/tests"
  :depends-on ("object-store-backend-s3" "http-protocol" "rove")
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:file "signing-test")
               (:file "defaults-test")
               (:file "credentials-edge-test")
               (:file "profile-precedence-test")
               (:file "ini-compat-test")
               (:file "botocore-profile-cases")
               (:file "profile-botocore-test")
               (:file "head-object-test"))
  :perform (test-op (o c)
             (unless (symbol-call :rove :run c)
               (error "tests failed for ~A" (component-name c)))))
