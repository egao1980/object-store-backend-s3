;;;; 2026-12-17 review (cl-stack#892): #20 3xx counted as success, #21 empty
;;;; or rewritten keys, #22 :metadata sent as raw headers.

(in-package #:object-store-backend-s3/tests)

(defun %recording-backend (status &key (body #()) headers)
  "Backend whose http-fn answers (STATUS BODY HEADERS) and records requests.
   → backend, and a function returning the requests, newest first."
  (let ((log '()))
    (values (make-s3-backend :endpoint "https://s3.amazonaws.com" :region "us-east-1"
                             :access-key "AKID" :secret-key "SECRET" :bucket "b"
                             :http-fn (lambda (req)
                                        (push req log)
                                        (list status body headers)))
            (lambda () log))))

(defun %octets (string)
  (encoding-protocol:encode string :encoding :utf-8))

(defparameter +upload-xml+
  "<InitiateMultipartUploadResult><UploadId>u1</UploadId></InitiateMultipartUploadResult>"
  "A CreateMultipartUpload answer, so a create that signals did so for its input.")

(defun %every-operation (s3)
  "Thunks for each operation that sends a request on S3."
  (list (lambda () (object-store-protocol:put-object s3 "k" "data"))
        (lambda () (object-store-protocol:get-object s3 "k"))
        (lambda () (object-store-protocol:delete-object s3 "k"))
        (lambda () (object-store-protocol:head-object s3 "k"))
        (lambda () (object-store-protocol:list-objects s3))
        (lambda () (object-store-protocol:create-multipart-upload s3 "k"))
        (lambda () (object-store-protocol:upload-part s3 "k" "u" 1 "data"))
        (lambda () (object-store-protocol:complete-multipart-upload s3 "k" "u" '((1 . "e"))))
        (lambda () (object-store-protocol:abort-multipart-upload s3 "k" "u"))))

(deftest redirect-statuses-signal
  (dolist (status '(301 302 304 307 308))
    (testing (format nil "HTTP ~a" status)
      (let ((s3 (%recording-backend
                 status
                 :body (%octets "<Error><Code>PermanentRedirect</Code><Endpoint>b.s3.eu-west-1.amazonaws.com</Endpoint></Error>"))))
        (loop for op in (%every-operation s3)
              for i from 0
              do (ok (signals (funcall op) 'object-store-protocol:object-store-error)
                     (format nil "operation ~a signals" i))))))
  (testing "301 names the endpoint and region S3 gave"
    (let ((s3 (%recording-backend
               301
               :body (%octets "<Error><Code>PermanentRedirect</Code><Endpoint>b.s3.eu-west-1.amazonaws.com</Endpoint></Error>")
               :headers '(("x-amz-bucket-region" . "eu-west-1")))))
      (let ((message (handler-case (progn (object-store-protocol:put-object s3 "k" "d") nil)
                       (object-store-protocol:object-store-error (e)
                         (object-store-protocol:object-store-error-message e)))))
        (ok (search "b.s3.eu-west-1.amazonaws.com" message) message)
        (ok (search "eu-west-1" message) message))))
  (testing "2xx stays success"
    (ok (object-store-protocol:put-object (%recording-backend 200) "k" "d"))
    (ok (eq t (object-store-protocol:delete-object (%recording-backend 204) "k")))))

(deftest empty-key-signals
  (multiple-value-bind (s3 log) (%recording-backend 200 :body (%octets +upload-xml+))
    (dolist (key '("" nil))
      (ok (signals (object-store-protocol:put-object s3 key "d") 'object-store-protocol:object-store-error))
      (ok (signals (object-store-protocol:get-object s3 key) 'object-store-protocol:object-store-error))
      (ok (signals (object-store-protocol:delete-object s3 key) 'object-store-protocol:object-store-error))
      (ok (signals (object-store-protocol:head-object s3 key) 'object-store-protocol:object-store-error))
      (ok (signals (object-store-protocol:presign-url s3 key) 'object-store-protocol:object-store-error))
      (ok (signals (object-store-protocol:create-multipart-upload s3 key) 'object-store-protocol:object-store-error)))
    (ok (null (funcall log)) "no request sent")))

(deftest leading-slash-kept
  (multiple-value-bind (s3 log) (%recording-backend 204)
    (object-store-protocol:delete-object s3 "a")
    (object-store-protocol:delete-object s3 "/a")
    (object-store-protocol:delete-object s3 "/")
    (let ((urls (reverse (mapcar #'s3-http-request-url (funcall log)))))
      (ok (equal '("https://s3.amazonaws.com/b/a"
                   "https://s3.amazonaws.com/b//a"
                   "https://s3.amazonaws.com/b//")
                 urls)
          (format nil "~s" urls)))
    (ok (search "/b//a?" (object-store-protocol:presign-url s3 "/a")))))

(deftest dot-segment-keys-signal
  (multiple-value-bind (s3 log) (%recording-backend 204)
    (dolist (key '("." ".." "x/../../other-bucket/y" "a/./b" "a/.." "../a"))
      (ok (signals (object-store-protocol:delete-object s3 key) 'object-store-protocol:object-store-error)
          key)
      (ok (signals (object-store-protocol:presign-url s3 key) 'object-store-protocol:object-store-error)
          key))
    (ok (null (funcall log)) "no request sent")
    (testing "dots inside a segment are fine"
      (ok (eq t (object-store-protocol:delete-object s3 "a/.hidden/..b/c."))))))

(defun %sent-header-names (request)
  (mapcar #'car (s3-http-request-headers request)))

(deftest metadata-sent-as-x-amz-meta
  (multiple-value-bind (s3 log) (%recording-backend 200)
    (object-store-protocol:put-object s3 "k" "d"
                                      :metadata '(("color" . "red") ("x-amz-acl" . "public-read")))
    (let ((names (%sent-header-names (first (funcall log)))))
      (ok (member "x-amz-meta-color" names :test #'string=) (format nil "~s" names))
      (ok (member "x-amz-meta-x-amz-acl" names :test #'string=))
      (ok (not (member "color" names :test #'string-equal)))
      (ok (not (member "x-amz-acl" names :test #'string-equal)) "no real S3 header from metadata"))))

(deftest multipart-metadata-sent-as-x-amz-meta
  (multiple-value-bind (s3 log)
      (%recording-backend 200 :body (%octets +upload-xml+))
    (object-store-protocol:create-multipart-upload s3 "k" :metadata '(("color" . "red")))
    (let ((names (%sent-header-names (first (funcall log)))))
      (ok (member "x-amz-meta-color" names :test #'string=) (format nil "~s" names))
      (ok (not (member "color" names :test #'string-equal))))))

(deftest bad-metadata-signals
  (multiple-value-bind (s3 log) (%recording-backend 200 :body (%octets +upload-xml+))
    (dolist (md '((("a:b" . "v")) (("a b" . "v")) (("" . "v"))
                  (("color" . "red
x-amz-acl: public-read")) (("color" . "r
ed"))))
      (ok (signals (object-store-protocol:put-object s3 "k" "d" :metadata md)
              'object-store-protocol:object-store-error)
          (format nil "~s" md))
      (ok (signals (object-store-protocol:create-multipart-upload s3 "k" :metadata md)
              'object-store-protocol:object-store-error)))
    (ok (null (funcall log)) "no request sent")))

(deftest head-object-reads-metadata
  (let ((s3 (%recording-backend 200 :headers '(("Content-Length" . "3")
                                               ("X-Amz-Meta-Color" . "red")
                                               ("x-amz-meta-owner" . "me")
                                               ("x-amz-version-id" . "v1")))))
    (let ((md (object-store-protocol:object-stat-metadata
               (object-store-protocol:head-object s3 "k"))))
      (ok (equal "red" (cdr (assoc "color" md :test #'string=))) (format nil "~s" md))
      (ok (equal "me" (cdr (assoc "owner" md :test #'string=))))
      (ok (= 2 (length md)))))
  (testing "hash-table headers"
    (let ((headers (make-hash-table :test #'equal)))
      (setf (gethash "x-amz-meta-color" headers) "red")
      (let ((s3 (%recording-backend 200 :headers headers)))
        (ok (equal '(("color" . "red"))
                   (object-store-protocol:object-stat-metadata
                    (object-store-protocol:head-object s3 "k"))))))))
