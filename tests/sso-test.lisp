;;;; #14: SSO details the botocore cases do not show: the cache file name,
;;;; the refreshed token written back, the role keys' expiry. Against the
;;;; local stub (chain-stub.lisp).

(in-package #:object-store-backend-s3/tests)

(defparameter +sso-session-config+
  "[profile dev]
sso_account_id = 123456789012
sso_role_name = Admin
sso_session = my-sso
[sso-session my-sso]
sso_start_url = https://d.awsapps.com/start
sso_region = us-east-1
")

(deftest sso-cache-file-names
  ;; Python: hashlib.sha1(KEY.encode()).hexdigest()
  (ok (equal "55ef7a9cf0faa7e6830be02dd04fb62b1c3c5000.json"
             (file-namestring (object-store-backend-s3::%sso-cache-path
                               "https://d.awsapps.com/start"))))
  (ok (equal "0ad374308c5a4e22f723adf10145eafad7c4031c.json"
             (file-namestring (object-store-backend-s3::%sso-cache-path "my-sso")))))

(deftest sso-oidc-endpoint-variable
  (%with-aws-env (home ("AWS_ENDPOINT_URL_SSO_OIDC" "http://oidc.test"))
    (ok (equal "http://oidc.test"
               (configured-endpoint-url (make-s3-backend :bucket "b") "sso-oidc")))))

(deftest sso-refresh-rewrites-the-cache
  (with-stub (port)
    (%with-aws-env (home ("AWS_ENDPOINT_URL_SSO" (format nil "http://127.0.0.1:~D/sso" port))
                         ("AWS_ENDPOINT_URL_SSO_OIDC" (format nil "http://127.0.0.1:~D/oidc" port)))
      (let* ((now (object-store-backend-s3::%now-seconds))
             (path (object-store-backend-s3::%sso-cache-path "my-sso"))
             (s3 (make-s3-backend :bucket "b" :profile "dev")))
        (%write-file (merge-pathnames ".aws/config" home) +sso-session-config+)
        (%write-file path
                     (json-protocol:encode
                      (list (cons "startUrl" "https://d.awsapps.com/start")
                            (cons "region" "us-east-1")
                            (cons "accessToken" "oldtok")
                            (cons "expiresAt" (stack-datetime:print-rfc3339
                                               (stack-datetime:make-instant (+ now 300))))
                            (cons "clientId" "cid")
                            (cons "clientSecret" "csecret")
                            (cons "refreshToken" "rt1")
                            (cons "registrationExpiresAt" "2099-01-01T00:00:00Z"))))
        (ok (equal "AKIDSSO-123456789012-Admin-REFRESHED-rt1" (s3-backend-credentials s3)))
        (ok (eql 4070908800 (s3-backend-credential-expiry s3)) "expiration ms → Unix seconds")
        (let* ((json (json-protocol:decode (uiop:read-file-string path)))
               (expires (object-store-backend-s3::%sso-time (gethash "expiresAt" json))))
          (ok (equal "REFRESHED-rt1" (gethash "accessToken" json)))
          (ok (equal "NEW-rt1" (gethash "refreshToken" json)))
          (ok (equal "cid" (gethash "clientId" json)) "registration kept")
          (ok (equal "2099-01-01T00:00:00Z" (gethash "registrationExpiresAt" json)))
          (ok (<= 3590 (- expires now) 3610) "expiresAt = now + expiresIn"))))))

(deftest sso-refresh-cache-file-mode
  ;; #17: the refreshed cache holds access + refresh tokens: 0600 as botocore
  ;; (mkstemp + os.replace). No mode bits on Windows.
  #+(and sbcl unix)
  (with-stub (port)
    (%with-aws-env (home ("AWS_ENDPOINT_URL_SSO" (format nil "http://127.0.0.1:~D/sso" port))
                         ("AWS_ENDPOINT_URL_SSO_OIDC" (format nil "http://127.0.0.1:~D/oidc" port)))
      (let* ((now (object-store-backend-s3::%now-seconds))
             (path (object-store-backend-s3::%sso-cache-path "my-sso"))
             (s3 (make-s3-backend :bucket "b" :profile "dev")))
        (%write-file (merge-pathnames ".aws/config" home) +sso-session-config+)
        (%write-file path
                     (json-protocol:encode
                      (list (cons "startUrl" "https://d.awsapps.com/start")
                            (cons "region" "us-east-1")
                            (cons "accessToken" "oldtok")
                            (cons "expiresAt" (stack-datetime:print-rfc3339
                                               (stack-datetime:make-instant (+ now 300))))
                            (cons "clientId" "cid")
                            (cons "clientSecret" "csecret")
                            (cons "refreshToken" "rt1")
                            (cons "registrationExpiresAt" "2099-01-01T00:00:00Z"))))
        (sb-posix:chmod (uiop:native-namestring path) #o644)
        (ok (equal "AKIDSSO-123456789012-Admin-REFRESHED-rt1" (s3-backend-credentials s3)))
        (ok (= #o600 (logand #o777 (sb-posix:stat-mode
                                    (sb-posix:stat (uiop:native-namestring path)))))
            "refreshed cache file is 0600")
        (ok (equal '("0ad374308c5a4e22f723adf10145eafad7c4031c.json")
                   (mapcar #'file-namestring
                           (uiop:directory-files (uiop:pathname-directory-pathname path))))
            "no temp file left"))))
  #-(and sbcl unix)
  (skip "no POSIX mode bits"))
