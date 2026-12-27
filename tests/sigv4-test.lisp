(in-package #:object-store-backend-s3/tests)

;;;; #24: the AWS SigV4 test suite, spaces in header values, presign expiry.

(defparameter *suite-access* "AKIDEXAMPLE")
(defparameter *suite-secret* "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY")

(deftest aws-sigv4-suite
  (dolist (case +sigv4-suite-cases+)
    (destructuring-bind (&key name method path query headers body canonical to-sign authorization)
        case
      (testing name
        (let* ((request (canonical-request method path query headers (octets-to-hex (sha256 body))))
               (hashed (octets-to-hex (sha256 request)))
               (scope "20150830/us-east-1/service/aws4_request")
               (sts (string-to-sign "20150830T123600Z" scope hashed)))
          (ok (equal canonical request))
          (ok (equal to-sign sts))
          (ok (search (format nil "Signature=~a"
                              (signature *suite-secret* "20150830" "us-east-1" sts "service"))
                      authorization)))))))

(defun %suite-store ()
  (make-s3-backend :endpoint "https://s3.amazonaws.com" :region "us-east-1" :bucket "bucket"
                   :access-key *suite-access* :secret-key *suite-secret*))

(deftest header-value-spaces-as-botocore
  (flet ((signature-of (authorization)
           (subseq authorization (search "Signature=" authorization))))
    (dolist (case +botocore-s3-header-cases+)
      (destructuring-bind (&key value authorization) case
        (let ((headers (s3-http-request-headers
                        (build-s3-request (%suite-store)
                                          :method :put :key "key"
                                          :extra-headers `(("x-amz-meta-note" . ,value))
                                          :amz-date "20150830T123600Z"
                                          :date-stamp "20150830"))))
          (ok (equal (signature-of authorization)
                     (signature-of (%assoc-val headers "authorization")))
              (format nil "signature of ~s" value))
          (ok (equal value (%assoc-val headers "x-amz-meta-note")) "sent as given"))))))

(deftest presign-as-botocore
  ;; the order of the query members is free
  (flet ((parts (url)
           (sort (uiop:split-string url :separator "?&") #'string<)))
    (dolist (case +botocore-s3-presign-cases+)
      (destructuring-bind (&key expires url) case
        (ok (equal (parts url)
                   (parts (object-store-protocol:presign-url
                           (%suite-store) "key" :method :put :expires expires
                           :amz-date "20150830T123600Z"
                           :date-stamp "20150830")))
            (format nil "~d seconds" expires))))))

(deftest presign-expires-range
  (dolist (expires '(0 -1 604801 1.5 "600" nil))
    (ok (signals (object-store-protocol:presign-url (%suite-store) "key" :expires expires)
            'object-store-protocol:object-store-error)
        (format nil "~s" expires))))
