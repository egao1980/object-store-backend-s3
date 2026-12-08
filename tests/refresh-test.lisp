;;;; #6: refreshing temporary keys, the ECS relative URI, MFA, explicit
;;;; region / endpoint. Against the local stub (chain-stub.lisp).

(in-package #:object-store-backend-s3/tests)

(defparameter +seq-expiry+ 1893456000 "2030-01-01T00:00:00Z in Unix seconds.")

(defun %at (seconds-before-expiry thunk)
  (let ((stack-datetime:*clock*
          (stack-datetime:make-fixed-clock
           (stack-datetime:make-instant (- +seq-expiry+ seconds-before-expiry)))))
    (funcall thunk)))

(defmacro %with-seq-container ((port s3) &body body)
  `(with-stub (,port)
     (%with-aws-env (home ("AWS_CONTAINER_CREDENTIALS_FULL_URI"
                           (format nil "http://127.0.0.1:~D/seq/creds" ,port)))
       ;; the stub thread reads the globals
       (setf *stub-sequence* 0
             *stub-seq-expiration* "2030-01-01T00:00:00Z")
       (let ((*credential-retry-sleep* 0)
             (,s3 (make-s3-backend :bucket "b")))
         ,@body))))

(defun %key (s3 seconds-before-expiry)
  (%at seconds-before-expiry (lambda () (nth-value 0 (s3-backend-credentials s3)))))

(deftest temporary-keys-refresh-before-expiry
  (%with-seq-container (port s3)
    (ok (equal "AKIDSEQ1" (%key s3 3600)) "first fetch")
    (ok (eql +seq-expiry+ (s3-backend-credential-expiry s3)) "Expiration kept as Unix seconds")
    (ok (equal "AKIDSEQ1" (%key s3 1800)) "outside the advisory window: kept")
    (ok (equal "AKIDSEQ2" (%key s3 700)) "advisory window: refreshed")
    (ok (equal "AKIDSEQ3" (%key s3 300)) "mandatory window: refreshed")))

(deftest failed-refresh-keeps-keys-until-mandatory
  (%with-seq-container (port s3)
    (ok (equal "AKIDSEQ1" (%key s3 3600)))
    (setf (uiop:getenv "AWS_CONTAINER_CREDENTIALS_FULL_URI")
          (format nil "http://127.0.0.1:~D/seq/fail" port))
    (ok (equal "AKIDSEQ1" (%key s3 700)) "advisory failure: the old keys stay")
    (ok (signals (%key s3 300) 's3-credential-error) "mandatory failure signals")))

(deftest explicit-keys-never-refresh
  (let ((s3 (make-s3-backend :bucket "b" :access-key "A" :secret-key "S")))
    (ok (equal '("A" "S" nil) (multiple-value-list (s3-backend-credentials s3))))
    (ok (null (s3-backend-credential-expiry s3)))))

(deftest container-relative-uri
  (with-stub (port)
    (%with-aws-env (home ("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI" "/container/creds"))
      (let ((*container-credentials-host* (format nil "127.0.0.1:~D" port)))
        (ok (equal "AKIDCONTAINER"
                   (nth-value 0 (s3-backend-credentials (make-s3-backend :bucket "b")))))))))

(deftest container-token-with-newline-is-refused
  (with-stub (port)
    (%with-aws-env (home ("AWS_CONTAINER_CREDENTIALS_FULL_URI"
                          (format nil "http://127.0.0.1:~D/container/creds" port))
                         ("AWS_CONTAINER_AUTHORIZATION_TOKEN" (format nil "a~%b")))
      (ok (signals (s3-backend-credentials (make-s3-backend :bucket "b")) 's3-credential-error)))))

(defun %mfa-config (home port)
  (%write-file (merge-pathnames ".aws/config" home)
               (format nil "[profile dev]~%role_arn = arn:aws:iam::1:role/r1~%source_profile = base~%mfa_serial = arn:aws:iam::1:mfa/me~%[profile base]~%aws_access_key_id = AKIDBASE~%aws_secret_access_key = S~%"))
  (setf (uiop:getenv "AWS_ENDPOINT_URL_STS") (format nil "http://127.0.0.1:~D/sts" port)))

(deftest assume-role-mfa-code
  (with-stub (port)
    (%with-aws-env (home)
      (%mfa-config home port)
      (testing "no handler: S3-MFA-CODE-REQUIRED names the serial"
        (let ((got (handler-case (s3-backend-credentials (make-s3-backend :bucket "b" :profile "dev"))
                     (s3-mfa-code-required (c) c))))
          (ok (typep got 's3-mfa-code-required))
          (ok (equal "arn:aws:iam::1:mfa/me"
                     (and (typep got 's3-mfa-code-required) (s3-mfa-code-required-serial got))))))
      (testing "USE-VALUE supplies the code"
        (ok (equal "ASIA-r1-AKIDBASE"
                   (handler-bind ((s3-mfa-code-required
                                    (lambda (c) (declare (ignore c)) (use-value "123456"))))
                     (nth-value 0 (s3-backend-credentials
                                   (make-s3-backend :bucket "b" :profile "dev"))))))))))

(deftest explicit-region-and-endpoint-win
  (%with-aws-env (home ("AWS_DEFAULT_REGION" "eu-west-1")
                       ("AWS_ENDPOINT_URL_S3" "http://minio:9000"))
    (let ((s3 (make-s3-backend :bucket "b" :region "ap-south-1" :endpoint "http://mine:1")))
      (ok (equal "ap-south-1" (s3-backend-region s3)))
      (ok (equal "http://mine:1" (s3-backend-endpoint s3))))
    (let ((s3 (make-s3-backend :bucket "b" :region "ap-south-1")))
      (ok (equal "http://minio:9000" (s3-backend-endpoint s3)) "AWS_ENDPOINT_URL_S3 still applies"))
    (let ((s3 (make-s3-backend :bucket "b")))
      (ok (equal "eu-west-1" (s3-backend-region s3)))
      (ok (equal "http://minio:9000" (s3-backend-endpoint s3))))))

(deftest regional-default-endpoint
  (ok (equal "https://s3.amazonaws.com" (default-s3-endpoint "us-east-1")))
  (ok (equal "https://s3.eu-west-1.amazonaws.com" (default-s3-endpoint "eu-west-1")))
  (ok (equal "https://s3.cn-north-1.amazonaws.com.cn" (default-s3-endpoint "cn-north-1"))))
