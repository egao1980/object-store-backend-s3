(in-package #:object-store-backend-s3)

;;; AWS Signature Version 4 (header-based). Testable primitives:
;;; CANONICAL-REQUEST, STRING-TO-SIGN, SIGNATURE, AUTHORIZATION-HEADER.

(defun uri-encode (string &key (encode-slash t))
  "RFC 3986 percent-encoding used by SigV4 (encoding-protocol:percent-encode):
   the UTF-8 octets of STRING, with only ASCII A-Z a-z 0-9 - . _ ~ unescaped
   (plus / when ENCODE-SLASH is NIL) and upper-case %XX for the rest."
  (encoding-protocol:percent-encode (string string)
                                    :safe (if encode-slash "" "/")))

(defun uri-encode-path (path)
  (if (or (null path) (string= path ""))
      "/"
      (uri-encode path :encode-slash nil)))

(defun %collapse-spaces (string)
  "STRING trimmed, each run of white space one space, as botocore and the AWS
SDK for Java do, tabs included."
  (with-output-to-string (out)
    (let ((gap nil) (started nil))
      (loop for char across string
            do (cond ((member (char-code char) '(9 10 11 12 13 32)) (setf gap t))
                     (t (when (and gap started) (write-char #\Space out))
                        (write-char char out)
                        (setf gap nil started t)))))))

(defun %normalize-headers (headers)
  "HEADERS is an alist (name . value). Names lowercased and sorted, white space
in values collapsed, the values of a repeated name joined by commas."
  (let ((merged '()))
    (loop for (name . value) in headers
          for key = (string-downcase (string name))
          for text = (%collapse-spaces (princ-to-string value))
          for known = (assoc key merged :test #'string=)
          do (if known
                 (setf (cdr known) (format nil "~a,~a" (cdr known) text))
                 (push (cons key text) merged)))
    (sort merged #'string< :key #'car)))

(defun canonical-query (query)
  "QUERY is an alist. URI-encoded keys and values, sorted by key, then value."
  (let ((pairs (loop for (key . value) in query
                     collect (cons (uri-encode (string key))
                                   (uri-encode (if value (princ-to-string value) ""))))))
    (format nil "~{~a~^&~}"
            (loop for (key . value)
                    in (sort pairs (lambda (a b)
                                     (or (string< (car a) (car b))
                                         (and (string= (car a) (car b))
                                              (string< (cdr a) (cdr b))))))
                  collect (format nil "~a=~a" key value)))))

(defun canonical-request (method path query headers payload-hash)
  "SigV4 canonical request string.
   METHOD is a string (GET/PUT/…). PATH is the URI path.
   QUERY is an alist or a preformatted string.
   HEADERS is an alist. PAYLOAD-HASH is lowercase hex SHA-256."
  (let* ((method (string-upcase (string method)))
         (path (uri-encode-path path))
         (qs (if (stringp query) query (canonical-query query)))
         (norm (%normalize-headers headers))
         (canonical-headers
          (format nil "~{~a:~a~%~}"
                  (loop for (n . v) in norm
                        collect n collect v)))
         (signed (format nil "~{~a~^;~}" (mapcar #'car norm))))
    (format nil "~a~%~a~%~a~%~a~%~a~%~a"
            method path qs canonical-headers signed payload-hash)))

(defun string-to-sign (amz-date credential-scope hashed-canonical-request)
  (format nil "AWS4-HMAC-SHA256~%~a~%~a~%~a"
          amz-date credential-scope hashed-canonical-request))

(defun credential-scope (date-stamp region service)
  (format nil "~a/~a/~a/aws4_request" date-stamp region service))

(defun signing-key (secret-key date-stamp region &optional (service "s3"))
  "Derive kSigning = HMAC(HMAC(HMAC(HMAC(AWS4||secret, date), region), service), aws4_request)."
  (let* ((k-date (hmac-sha256 (concatenate 'string "AWS4" secret-key) date-stamp))
         (k-region (hmac-sha256 k-date region))
         (k-service (hmac-sha256 k-region service)))
    (hmac-sha256 k-service "aws4_request")))

(defun signature (secret-key date-stamp region string-to-sign
                  &optional (service "s3"))
  "Hex HMAC-SHA256 of STRING-TO-SIGN under the derived signing key."
  (octets-to-hex
   (hmac-sha256 (signing-key secret-key date-stamp region service)
                string-to-sign)))

(defun authorization-header (access-key date-stamp region signed-headers
                             signature-hex &optional (service "s3"))
  (format nil "AWS4-HMAC-SHA256 Credential=~a/~a,SignedHeaders=~a,Signature=~a"
          access-key
          (credential-scope date-stamp region service)
          signed-headers
          signature-hex))

(defun %signed-headers-string (headers)
  (format nil "~{~a~^;~}" (mapcar #'car (%normalize-headers headers))))

(defun empty-payload-hash ()
  (octets-to-hex (sha256 #())))

(defun payload-hash (body)
  (octets-to-hex
   (sha256 (if (or (null body) (and (vectorp body) (zerop (length body))))
               (make-array 0 :element-type '(unsigned-byte 8))
               (utf8-octets body)))))

(defun sign-s3-request (&key method path query headers body
                          access-key secret-key region
                          amz-date date-stamp
                          (service "s3")
                          (payload-hash nil payload-hash-p))
  "Return (values authorization-header signed-headers-alist payload-hash).
   AMZ-DATE is like 20130524T000000Z; DATE-STAMP is 20130524."
  (let* ((payload (if payload-hash-p
                      payload-hash
                      (payload-hash body)))
         (hdrs (copy-list headers))
         (hdrs (acons "x-amz-date" amz-date
                      (remove "x-amz-date" hdrs :key #'car :test #'string-equal)))
         (hdrs (acons "x-amz-content-sha256" payload
                      (remove "x-amz-content-sha256" hdrs
                              :key #'car :test #'string-equal)))
         (canon (canonical-request method path query hdrs payload))
         (hashed (octets-to-hex (sha256 canon)))
         (scope (credential-scope date-stamp region service))
         (sts (string-to-sign amz-date scope hashed))
         (sig (signature secret-key date-stamp region sts service))
         (signed (%signed-headers-string hdrs))
         (auth (authorization-header access-key date-stamp region signed sig service)))
    (values auth
            (acons "authorization" auth hdrs)
            payload
            canon
            sts
            sig)))
