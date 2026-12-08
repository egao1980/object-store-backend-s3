;;;; The local stand-in for the container endpoint, IMDS, STS and the SSO
;;;; portal: the same answers as STUB in tests/fixtures/gen-chain.py (its
;;;; docstring is the spec), on an http-server-protocol server. Requests go
;;;; out through http-backend-async: never real AWS.

(in-package #:object-store-backend-s3/tests)

(defparameter +far-expiration+ "2099-01-01T00:00:00Z")

(defvar *stub-hits* nil
  "Paths the stub served, newest first (a list in a cons, shared with its thread).")

(defvar *stub-sequence* 0
  "Global (the server thread reads it). Bumped per /seq request: /seq/creds gives AKIDSEQ<n> expiring at
   *STUB-SEQ-EXPIRATION*.")

(defvar *stub-seq-expiration* +far-expiration+)

(defun %stub-header (env name)
  (let ((headers (getf env :headers)))
    (and (hash-table-p headers) (values (gethash (string-downcase name) headers)))))

(defun %stub-body (env)
  (let ((in (getf env :raw-body))
        (n (getf env :content-length)))
    (if (and in n (plusp n))
        (let ((buf (make-array n :element-type '(unsigned-byte 8))))
          (read-sequence buf in)
          (encoding-protocol:decode buf :encoding :utf-8))
        "")))

(defun %form (text)
  "application/x-www-form-urlencoded TEXT → alist."
  (and (plusp (length text)) (quri:url-decode-params text)))

(defun %reply (status body &optional (type "text/plain"))
  (list status (list :content-type type) (list body)))

(defun %creds-json (prefix &key (token t) (expiration +far-expiration+))
  (json-protocol:encode
   (append (list (cons "Code" "Success")
                 (cons "AccessKeyId" (format nil "AKID~A" prefix))
                 (cons "SecretAccessKey" (format nil "SECRET~A" prefix)))
           (and token (list (cons "Token" (format nil "TOKEN~A" prefix))))
           (and expiration (list (cons "Expiration" expiration))))))

(defun %stub-imds (env method path)
  (let* ((slash (position #\/ path :start 1))
         (prefix (subseq path 1 slash))
         (rest (subseq path (1+ slash)))
         (token (%stub-header env "x-aws-ec2-metadata-token"))
         (base "latest/meta-data/iam/security-credentials/"))
    (cond ((string= prefix "imdsbroken") (%reply 500 "broken"))
          ((and (string= rest "latest/api/token") (eq method :put))
           (if (string= prefix "imdsv1") (%reply 404 "no token") (%reply 200 "IMDSTOKEN")))
          ((and (string/= prefix "imdsv1") (not (equal token "IMDSTOKEN")))
           (%reply 401 "token required"))
          ((string= rest base) (%reply 200 "role-a"))
          ((string= rest (concatenate 'string base "role-a"))
           (cond ((string= prefix "imdspartial") (%reply 200 (%creds-json "IMDS" :token nil)))
                 ((string= prefix "imdsv1") (%reply 200 (%creds-json "IMDSV1")))
                 (t (%reply 200 (%creds-json "IMDS")))))
          (t (%reply 404 "not found")))))

(defun %stub-sts (env)
  (let* ((form (%form (%stub-body env)))
         (field (lambda (name) (cdr (assoc name form :test #'string=))))
         (action (funcall field "Action"))
         (arn (or (funcall field "RoleArn") ""))
         (role (subseq arn (1+ (or (position #\/ arn :from-end t) -1))))
         (auth (or (%stub-header env "authorization") ""))
         (name (or (funcall field "RoleSessionName") "")))
    (if (string= role "denied")
        (%reply 403 "<ErrorResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>denied</Message></Error></ErrorResponse>"
                "text/xml")
        (let* ((source (if (equal action "AssumeRoleWithWebIdentity")
                           (concatenate 'string "WEB-" (or (funcall field "WebIdentityToken") ""))
                           (let ((at (search "Credential=" auth)))
                             (if at
                                 (let ((start (+ at 11)))
                                   (subseq auth start (position #\/ auth :start start)))
                                 "UNSIGNED"))))
               (token (format nil "TOKEN-~A~@[-~A~]~@[-d~A~]"
                              (if (uiop:string-prefix-p "botocore-session-" name) "generated" name)
                              (funcall field "ExternalId")
                              (funcall field "DurationSeconds"))))
          (%reply 200 (format nil "<~AResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><~:*~AResult><Credentials><AccessKeyId>ASIA-~A-~A</AccessKeyId><SecretAccessKey>SECRET-~A</SecretAccessKey><SessionToken>~A</SessionToken><Expiration>~A</Expiration></Credentials></~A~:*Result></~AResponse>"
                              action role source role token +far-expiration+ action action)
                  "text/xml")))))

(defun %stub-app (hits)
  (lambda (env)
    (let ((method (getf env :request-method))
          (path (getf env :path-info)))
      (push path (car hits))
      (cond ((uiop:string-prefix-p "/imds" path) (%stub-imds env method path))
            ((string= path "/container/creds")
             (let ((auth (%stub-header env "authorization")))
               (%reply 200 (%creds-json (format nil "CONTAINER~@[-~A~]" auth)) "application/json")))
            ((string= path "/container/fail") (%reply 500 "fail"))
            ((string= path "/container/badjson") (%reply 200 "not json"))
            ((string= path "/seq/creds")
             (%reply 200 (%creds-json (format nil "SEQ~D" (incf *stub-sequence*))
                                      :expiration *stub-seq-expiration*)
                     "application/json"))
            ((string= path "/seq/fail") (%reply 500 "fail"))
            ((uiop:string-prefix-p "/sts" path) (%stub-sts env))
            (t (%reply 404 "not found"))))))

(defun %free-port ()
  (let ((socket (usocket:socket-listen "127.0.0.1" 0 :reuse-address t)))
    (prog1 (usocket:get-local-port socket) (usocket:socket-close socket))))

(defun call-with-stub (thunk)
  "THUNK with the port of a running stub server; requests go through
   http-backend-async."
  (let* ((port (%free-port))
         (hits (list '()))
         (server (http-server-protocol:serve
                  (%stub-app hits)
                  :port port :log (make-broadcast-stream)
                  :backend (http-server-backend-hunchentoot:make-hunchentoot-backend)))
         (http-protocol:*http-backend* (http-backend-async:make-async-backend))
         (*stub-hits* hits))
    (unwind-protect (funcall thunk port)
      (http-server-protocol:stop server))))

(defmacro with-stub ((port) &body body)
  `(call-with-stub (lambda (,port) (declare (ignorable ,port)) ,@body)))

;; http-backend-async runs on libuv here (as dns-backend-doh does)
(unless http-backend-async:*event-backend-maker*
  (setf http-backend-async:*event-backend-maker* #'event-backend-libuv:make-libuv-backend))
