(in-package #:object-store-backend-s3)

(defstruct s3-http-request
  method
  url
  headers
  body
  query
  timeout)

(defclass s3-backend (object-store)
  ((endpoint :initarg :endpoint :accessor s3-backend-endpoint
             :initform "https://s3.amazonaws.com")
   (region :initarg :region :accessor s3-backend-region :initform "us-east-1")
   (access-key :initarg :access-key :accessor s3-backend-access-key :initform nil
               :documentation "Explicit, or filled in from the credential chain on first use.")
   (secret-key :initarg :secret-key :accessor s3-backend-secret-key :initform nil)
   (session-token :initarg :session-token :accessor s3-backend-session-token
                  :initform nil
                  :documentation "Temporary-credential token, sent as x-amz-security-token.")
   (profile :initarg :profile :accessor s3-backend-profile :initform nil
            :documentation "Shared-file profile for the credential chain (NIL: AWS_PROFILE, AWS_DEFAULT_PROFILE, \"default\").")
   (bucket :initarg :bucket :accessor s3-backend-bucket :initform nil)
   (http-fn :initarg :http-fn :accessor s3-backend-http-fn :initform nil
            :documentation "Function of one S3-HTTP-REQUEST → response; NIL sends through http-protocol (SEND-WITH-HTTP-PROTOCOL).")
   (service :initarg :service :accessor s3-backend-service :initform "s3")
   (credential-provider :initform nil :accessor s3-backend-credential-provider
                        :documentation "The chain provider that gave the keys (refreshed through it), NIL for explicit keys.")
   (credential-expiry :initform nil :accessor s3-backend-credential-expiry
                      :documentation "Unix seconds when the chain's temporary keys expire, or NIL.")))

(defun make-s3-backend (&key endpoint region access-key secret-key session-token
                             profile bucket http-fn)
  "An S3-BACKEND (boto3 client shape).

   ACCESS-KEY / SECRET-KEY (+ SESSION-TOKEN): explicit credentials. Without
   them the first request resolves *S3-CREDENTIAL-PROVIDERS* (botocore's
   chain: environment, assume-role, web identity, SSO, shared files,
   credential_process, container, IMDS). See S3-BACKEND-CREDENTIALS.
   PROFILE: else AWS_DEFAULT_PROFILE, AWS_PROFILE, \"default\".
   REGION: explicit, else AWS_REGION, AWS_DEFAULT_REGION, the profile's
   region, \"us-east-1\".
   ENDPOINT: explicit, else AWS_ENDPOINT_URL_S3, AWS_ENDPOINT_URL, the
   profile's services section, its endpoint_url (CONFIGURED-ENDPOINT-URL),
   else the region's S3 endpoint (DEFAULT-S3-ENDPOINT).
   HTTP-FN: function of one S3-HTTP-REQUEST → response (a list
   (status body headers) or an http-protocol:http-response); NIL sends
   through http-protocol (SEND-WITH-HTTP-PROTOCOL). Credential requests
   (container, IMDS, STS) go through it too."
  (let ((backend (make-instance 's3-backend
                                :endpoint endpoint
                                :region region
                                :access-key access-key
                                :secret-key secret-key
                                :session-token session-token
                                :profile profile
                                :bucket bucket
                                :http-fn http-fn)))
    (unless region
      (setf (s3-backend-region backend) (%resolve-region backend)))
    (unless endpoint
      (setf (s3-backend-endpoint backend)
            (or (configured-endpoint-url backend "s3")
                (default-s3-endpoint (s3-backend-region backend)))))
    backend))

(defun use-s3-backend (&rest args &key &allow-other-keys)
  (setf object-store-protocol:*object-store* (apply #'make-s3-backend args)))

(defun %strip-scheme-host (endpoint)
  (let* ((s (string-right-trim "/" endpoint))
         (scheme-end (search "://" s))
         (rest (if scheme-end (subseq s (+ scheme-end 3)) s))
         (slash (position #\/ rest)))
    (values (if slash (subseq rest 0 slash) rest)
            (if slash (subseq rest slash) ""))))

(defun %check-key (backend key)
  "Signal OBJECT-STORE-ERROR unless KEY names an object (#21): a non-empty
   string with no `.` or `..` path segment (a client or proxy that removes
   dot segments would address another object or bucket)."
  (flet ((refuse (why)
           (error 'object-store-error :key key :store backend
                                      :message (format nil "S3: ~a object key ~s" why key))))
    (unless (and (stringp key) (plusp (length key)))
      (refuse "empty"))
    (loop for start = 0 then (1+ end)
          for end = (position #\/ key :start start)
          for segment = (subseq key start end)
          when (or (string= segment ".") (string= segment ".."))
            do (refuse "dot segment in")
          while end)
    key))

(defun %object-path (backend key)
  "Request path of KEY in BACKEND's bucket: `/bucket/KEY`, the key as given
   (a leading `/` is part of the key, as in S3). KEY :BUCKET: the bucket
   itself (ListObjectsV2); any other key must pass %CHECK-KEY."
  (let ((bucket (s3-backend-bucket backend))
        (key (if (eq key :bucket) "" (%check-key backend key))))
    (if bucket
        (format nil "/~a/~a" bucket key)
        (format nil "/~a" key))))

(defun %host (backend)
  (nth-value 0 (%strip-scheme-host (s3-backend-endpoint backend))))

(defun %amz-now ()
  "UTC timestamp pair (amz-date date-stamp). Uses GET-UNIVERSAL-TIME."
  (multiple-value-bind (sec min hour date month year)
      (decode-universal-time (get-universal-time) 0)
    (values (format nil "~4,'0d~2,'0d~2,'0dT~2,'0d~2,'0d~2,'0dZ"
                    year month date hour min sec)
            (format nil "~4,'0d~2,'0d~2,'0d" year month date))))

(defun build-s3-request (backend &key (method :get) (key :bucket) query body
                                 extra-headers
                                 amz-date date-stamp
                                 content-type)
  "Build a signed S3-HTTP-REQUEST. Does not send it. Credentials come from
   S3-BACKEND-CREDENTIALS (explicit, else the chain); a session token is
   sent as the signed x-amz-security-token header. KEY omitted (or
   :BUCKET) addresses the bucket; a key that is empty or has a `.` / `..`
   segment signals OBJECT-STORE-ERROR."
  (multiple-value-bind (access-key secret-key session-token)
      (s3-backend-credentials backend)
    (multiple-value-bind (auto-amz auto-date) (%amz-now)
      (let* ((amz-date (or amz-date auto-amz))
             (date-stamp (or date-stamp auto-date))
             (path (%object-path backend key))
             (host (%host backend))
             (headers (copy-list extra-headers)))
        (unless (assoc "host" headers :test #'string-equal)
          (push (cons "host" host) headers))
        (when content-type
          (push (cons "content-type" content-type) headers))
        (when session-token
          (setf headers (acons "x-amz-security-token" session-token
                               (remove "x-amz-security-token" headers
                                       :key #'car :test #'string-equal))))
        (multiple-value-bind (auth signed-headers payload)
            (sign-s3-request :method method :path path :query query
                             :headers headers :body body
                             :access-key access-key
                             :secret-key secret-key
                             :region (s3-backend-region backend)
                             :amz-date amz-date :date-stamp date-stamp
                             :service (s3-backend-service backend))
          (declare (ignore auth payload))
          (let* ((qs (canonical-query query))
                 (base (string-right-trim "/" (s3-backend-endpoint backend)))
                 (url (if (plusp (length qs))
                          (format nil "~a~a?~a" base (uri-encode-path path) qs)
                          (format nil "~a~a" base (uri-encode-path path)))))
            (make-s3-http-request :method (intern (string-upcase (string method)) :keyword)
                                  :url url
                                  :headers signed-headers
                                  :body body
                                  :query query)))))))

(defun %header-alist (req)
  (s3-http-request-headers req))

(defun %header-value (headers name)
  "Look up NAME in an alist or EQUAL hash-table (http-protocol lowercase keys)."
  (let ((want (string-downcase (string name))))
    (cond
      ((null headers) nil)
      ((hash-table-p headers)
       (or (gethash name headers)
           (gethash want headers)
           (loop for k being the hash-keys of headers using (hash-value v)
                 when (and (or (stringp k) (symbolp k))
                           (string-equal (string k) want))
                   return v)))
      ((consp headers)
       (cdr (assoc name headers :test #'string-equal)))
      (t nil))))

(defun %default-http-backend ()
  "The http-protocol backend the default http-fn sends with: the bound
   http-protocol:*http-backend*, else cl-stack-http's ENSURE-HTTP-BACKEND
   (its :auto order) when that facade is loaded."
  (or http-protocol:*http-backend*
      (let* ((pkg (find-package :cl-stack-http))
             (ensure (and pkg (find-symbol "ENSURE-HTTP-BACKEND" pkg))))
        (and ensure (fboundp ensure) (funcall ensure)))
      (error 'object-store-error
             :message "S3: no HTTP client. Bind http-protocol:*http-backend* (for example (setf http-protocol:*http-backend* (cl-stack-http:ensure-http-backend))), load cl-stack-http, or pass :http-fn")))

(defun send-with-http-protocol (request)
  "The default http-fn: send the S3-HTTP-REQUEST through http-protocol (the
   bound *HTTP-BACKEND* / *HTTP-CLIENT*, else cl-stack-http's :auto backend).
   → http-protocol:http-response. The body is kept as S3 stored it (no
   Content-Encoding decoding); 4xx/5xx come back as responses."
  (check-type request s3-http-request)
  (apply #'http:request (s3-http-request-method request)
         (s3-http-request-url request)
         :backend (%default-http-backend)
         :headers (s3-http-request-headers request)
         :content (s3-http-request-body request)
         :decompress nil
         :raise-for-status nil
         (let ((timeout (s3-http-request-timeout request)))
           (and timeout (list :timeout timeout)))))

(defun %invoke-http (backend req)
  "Send REQ (an S3-HTTP-REQUEST) with BACKEND's http-fn, else
   SEND-WITH-HTTP-PROTOCOL. A user http-fn always gets the S3-HTTP-REQUEST,
   whatever else the image loaded (#5)."
  (funcall (or (s3-backend-http-fn backend) #'send-with-http-protocol) req))

(defun %response-status (response)
  "Status of an http-fn RESPONSE: an http-protocol:http-response, an integer,
   (status body headers), or a plist with :STATUS (default 200)."
  (cond
   ((typep response 'http-protocol:http-response)
    (http-protocol:response-status response))
   ((integerp response) response)
   ((and (consp response) (integerp (car response))) (car response))
   (t (getf (if (listp response) response nil) :status 200))))

(defun %response-body (response)
  (cond
   ((typep response 'http-protocol:http-response)
    (let ((b (http-protocol:response-body response)))
      (if (stringp b) (utf8-octets b) b)))
   ((stringp response) (utf8-octets response))
   ((vectorp response) response)
   ((and (consp response) (integerp (car response))) (cadr response))
   (t (getf (if (listp response) response nil) :body #()))))

(defun %response-headers (response)
  (cond
   ((typep response 'http-protocol:http-response)
    (http-protocol:response-headers response))
   ((and (consp response) (integerp (car response))) (caddr response))
   (t (getf (if (listp response) response nil) :headers nil))))

(defun %etag-from-headers (headers)
  (%header-value headers "etag"))

(defun %content-length (headers)
  "Content-Length of HEADERS as an integer (a header value may be a string
   or, from some backends, an integer); 0 when it is missing or not a
   number."
  (let ((value (%header-value headers "content-length")))
    (or (typecase value
          ((integer 0) value)
          (string (parse-integer value :junk-allowed t)))
        0)))

(defun %body-text (body)
  "Response BODY as text: UTF-8 (encoding-protocol), or NIL when it is not
   valid UTF-8 (error messages must not fail on a binary body)."
  (cond ((stringp body) body)
        ((and (vectorp body) (plusp (length body)))
         (handler-case (encoding-protocol:decode (utf8-octets body) :encoding :utf-8)
           (encoding-protocol:encoding-error () nil)))
        (t nil)))

(defun %parse-xml (store key body)
  "Parse an S3 XML response BODY (octets) with xml-protocol → root element."
  (handler-case (xml-protocol:document-root-element
                 (xml-protocol:decode-octets (utf8-octets body)))
    (xml-protocol:xml-error (e)
      (error 'object-store-error :key key :store store
             :message (format nil "S3: malformed XML response: ~A" e)))))

(defun %child-text (element name)
  (let ((child (and element (xml-protocol:xml-child element name))))
    (and child (xml-protocol:xml-element-text child))))

(defun parse-list-objects-v2 (root)
  "ListBucketResult element → OBJECT-LISTING (Contents, IsTruncated,
   NextContinuationToken)."
  (make-object-listing
   :objects (loop for c in (xml-protocol:xml-children-named root "Contents")
                  collect (let ((size (%child-text c "Size")))
                            (make-object-stat
                             :key (%child-text c "Key")
                             :size (and size (parse-integer size :junk-allowed t))
                             :etag (%child-text c "ETag")
                             :last-modified (%child-text c "LastModified"))))
   :continuation-token (%child-text root "NextContinuationToken")
   :truncated-p (let ((s (%child-text root "IsTruncated")))
                  (and s (string-equal (string-trim " " s) "true") t))))

(defun %redirect-detail (body)
  "(code endpoint region) from an S3 <Error> BODY, or NIL when the body is
   not XML."
  (when (%body-text body)
    (handler-case
        (let ((root (xml-protocol:document-root-element
                     (xml-protocol:decode-octets (utf8-octets body)))))
          (list (%child-text root "Code")
                (%child-text root "Endpoint")
                (%child-text root "Region")))
      (xml-protocol:xml-error () nil))))

(defun %raise-http (backend key status body &optional headers)
  "Signal for any STATUS outside 2xx (#20): OBJECT-NOT-FOUND (404),
   OBJECT-PRECONDITION-FAILED (412), else OBJECT-STORE-ERROR. A 3xx (S3's
   PermanentRedirect / TemporaryRedirect for a bucket in another region)
   names the endpoint and region S3 sent."
  (cond
    ((<= 200 status 299) nil)
    ((= status 404)
     (error 'object-not-found :key key :store backend
                              :message (format nil "S3 404 ~a" key)))
    ((= status 412)
     (error 'object-precondition-failed :key key :store backend
                                        :message "S3 412 precondition failed"))
    ((<= 300 status 399)
     (destructuring-bind (&optional code endpoint region) (%redirect-detail body)
       (error 'object-store-error :key key :store backend
                                  :message (format nil "S3 HTTP ~a~@[ ~a~]: not followed~@[; endpoint ~a~]~@[; region ~a~]~@[; location ~a~]"
                                                   status code endpoint
                                                   (or region (%header-value headers "x-amz-bucket-region"))
                                                   (%header-value headers "location")))))
    (t
     (error 'object-store-error :key key :store backend
                                :message (format nil "S3 HTTP ~a~@[ ~a~]" status
                                                 (%body-text body))))))

(defun %http-token-char-p (char)
  "CHAR is an RFC 9110 tchar."
  (or (char<= #\a char #\z) (char<= #\A char #\Z) (char<= #\0 char #\9)
      (find char "!#$%&'*+-.^_`|~")))

(defun %metadata-headers (store key metadata)
  "METADATA alist (name . value) → `x-amz-meta-NAME` request headers (#22),
   so a name can never set another S3 header. A name must be an HTTP token
   and a value must hold no control character, or OBJECT-STORE-ERROR."
  (loop for (name . value) in metadata
        for n = (string-downcase (string name))
        for v = (princ-to-string value)
        do (unless (and (plusp (length n)) (every #'%http-token-char-p n))
             (error 'object-store-error :key key :store store
                                        :message (format nil "S3: metadata name ~s is not an HTTP token" n)))
           (when (find-if (lambda (c) (or (and (char< c #\Space) (char/= c #\Tab))
                                          (char= c (code-char 127))))
                          v)
             (error 'object-store-error :key key :store store
                                        :message (format nil "S3: metadata ~s has a control character in its value" n)))
        collect (cons (concatenate 'string "x-amz-meta-" n) v)))

(defun %metadata-from-headers (headers)
  "`x-amz-meta-*` response HEADERS (alist or hash-table) → metadata alist,
   names without the prefix, lowercased."
  (let ((out '()))
    (flet ((take (name value)
             (when (or (stringp name) (symbolp name))
               (let ((n (string-downcase (string name))))
                 (when (and (> (length n) 11) (string= "x-amz-meta-" n :end2 11))
                   (push (cons (subseq n 11) value) out))))))
      (cond ((hash-table-p headers) (maphash #'take headers))
            ((listp headers) (loop for (n . v) in headers do (take n v)))))
    (nreverse out)))

(defmethod put-object ((store s3-backend) key data &key content-type metadata
                       if-match if-none-match)
  (call-with-object-store-retry
   (lambda ()
     (let* ((bytes (coerce-object-octets data))
            (extra (%metadata-headers store key metadata)))
       (when if-match
         (push (cons "if-match" if-match) extra))
       (when if-none-match
         (push (cons "if-none-match" (if (eq if-none-match t) "*" if-none-match))
               extra))
       (let* ((req (build-s3-request store :method :put :key key :body bytes
                                     :content-type content-type
                                     :extra-headers extra))
              (resp (%invoke-http store req))
              (status (%response-status resp)))
         (%raise-http store key status (%response-body resp) (%response-headers resp))
         (make-object-stat :key key
                           :size (length bytes)
                           :etag (%etag-from-headers (%response-headers resp))
                           :content-type (or content-type "application/octet-stream")))))))

(defmethod get-object ((store s3-backend) key &key stream)
  (call-with-object-store-retry
   (lambda ()
     (let* ((req (build-s3-request store :method :get :key key))
            (resp (%invoke-http store req))
            (status (%response-status resp))
            (body (%response-body resp)))
       (when (= status 404)
         (restart-case
             (error 'object-not-found :key key :store store
                                      :message (format nil "S3 404 ~a" key))
           (use-value (value)
             :report "Use a supplied object body"
             (return-from get-object (emit-object-body value :stream stream)))))
       (%raise-http store key status body (%response-headers resp))
       ;; An empty object: no body, or an empty vector of any element type
       ;; (#() is not octets for COERCE-OBJECT-OCTETS).
       (emit-object-body (if (and body (plusp (length body)))
                             body
                             (make-array 0 :element-type '(unsigned-byte 8)))
                         :stream stream)))))

(defmethod delete-object ((store s3-backend) key &key)
  (call-with-object-store-retry
   (lambda ()
     (let* ((req (build-s3-request store :method :delete :key key))
            (resp (%invoke-http store req))
            (status (%response-status resp)))
       (when (= status 404)
         (restart-case
             (error 'object-not-found :key key :store store)
           (use-value (value)
             :report "Treat as deleted"
             (return-from delete-object value))))
       (%raise-http store key status (%response-body resp) (%response-headers resp))
       t))))

(defmethod head-object ((store s3-backend) key &key)
  "OBJECT-STAT of KEY from a HEAD request: size from Content-Length,
   etag, content type and Last-Modified (botocore head_object's
   ContentLength, ETag, ContentType, LastModified)."
  (call-with-object-store-retry
   (lambda ()
     (let* ((req (build-s3-request store :method :head :key key))
            (resp (%invoke-http store req))
            (status (%response-status resp)))
       (when (= status 404)
         (restart-case
             (error 'object-not-found :key key :store store)
           (use-value (value)
             :report "Use a supplied object-stat"
             (return-from head-object value))))
       (%raise-http store key status (%response-body resp) (%response-headers resp))
       (let ((headers (%response-headers resp)))
         (make-object-stat
          :key key
          :size (%content-length headers)
          :etag (%etag-from-headers headers)
          :content-type (or (%header-value headers "content-type")
                            "application/octet-stream")
          :last-modified (%header-value headers "last-modified")
          :metadata (%metadata-from-headers headers)))))))

(defmethod list-objects ((store s3-backend) &key prefix continuation-token max-keys)
  (let* ((query (append (when prefix (list (cons "prefix" prefix)))
                        (when continuation-token
                          (list (cons "continuation-token" continuation-token)))
                        (when max-keys
                          (list (cons "max-keys" (princ-to-string max-keys))))
                        (list (cons "list-type" "2"))))
         (req (build-s3-request store :method :get :query query))
         (resp (%invoke-http store req))
         (status (%response-status resp)))
    (%raise-http store nil status (%response-body resp) (%response-headers resp))
    (parse-list-objects-v2 (%parse-xml store nil (%response-body resp)))))

(defun %check-expires (store key expires)
  "Signal OBJECT-STORE-ERROR unless EXPIRES is what SigV4 takes: whole seconds,
one week at most (#24). S3 refuses the URL otherwise, only when it is used."
  (unless (typep expires '(integer 1 604800))
    (error 'object-store-error
           :key key :store store
           :message (format nil "S3: presign-url :expires is ~s, not 1 to 604800 seconds"
                            expires))))

(defmethod presign-url ((store s3-backend) key &key (method :get) (expires 3600)
                        amz-date date-stamp)
  "SigV4 query-string URL for KEY. The payload hash is UNSIGNED-PAYLOAD (a
   presigned URL cannot know the body); temporary credentials add
   X-Amz-Security-Token. AMZ-DATE / DATE-STAMP fix the signing time (tests)."
  (%check-expires store key expires)
  (multiple-value-bind (access-key secret-key session-token)
      (s3-backend-credentials store)
    (multiple-value-bind (auto-amz auto-date) (%amz-now)
      (let* ((amz-date (or amz-date auto-amz))
             (date-stamp (or date-stamp auto-date))
             (path (%object-path store key))
             (host (%host store))
             (scope (credential-scope date-stamp (s3-backend-region store) "s3"))
             (query (append
                     (list (cons "X-Amz-Algorithm" "AWS4-HMAC-SHA256")
                           (cons "X-Amz-Credential"
                                 (format nil "~a/~a" access-key scope))
                           (cons "X-Amz-Date" amz-date)
                           (cons "X-Amz-Expires" (princ-to-string expires)))
                     (when session-token
                       (list (cons "X-Amz-Security-Token" session-token)))
                     (list (cons "X-Amz-SignedHeaders" "host"))))
             (headers (list (cons "host" host)))
             (canon (canonical-request method path query headers "UNSIGNED-PAYLOAD"))
             (hashed (octets-to-hex (sha256 canon)))
             (sts (string-to-sign amz-date scope hashed))
             (sig (signature secret-key date-stamp (s3-backend-region store) sts))
             (qs (canonical-query (acons "X-Amz-Signature" sig query)))
             (base (string-right-trim "/" (s3-backend-endpoint store))))
        (format nil "~a~a?~a" base (uri-encode-path path) qs)))))

(defmethod create-multipart-upload ((store s3-backend) key &key content-type metadata)
  (let* ((query (list (cons "uploads" "")))
         (req (build-s3-request store :method :post :key key :query query
                                      :content-type content-type
                                      :extra-headers (%metadata-headers store key metadata)))
         (resp (%invoke-http store req)))
    (%raise-http store key (%response-status resp) (%response-body resp) (%response-headers resp))
    (let ((upload-id (%child-text (%parse-xml store key (%response-body resp)) "UploadId")))
      (unless (and upload-id (plusp (length upload-id)))
        (error 'object-store-error :key key :store store
               :message "S3: InitiateMultipartUploadResult has no UploadId"))
      upload-id)))

(defmethod upload-part ((store s3-backend) key upload-id part-number data &key)
  (let* ((bytes (coerce-object-octets data))
         (query (list (cons "partNumber" (princ-to-string part-number))
                      (cons "uploadId" upload-id)))
         (req (build-s3-request store :method :put :key key :query query :body bytes))
         (resp (%invoke-http store req)))
    (%raise-http store key (%response-status resp) (%response-body resp) (%response-headers resp))
    (or (%etag-from-headers (%response-headers resp)) "")))

(defmethod complete-multipart-upload ((store s3-backend) key upload-id parts &key)
  (let* ((xml (xml-protocol:encode-to-octets
               (apply #'xml-protocol:make-xml-element "CompleteMultipartUpload" nil
                      (loop for p in parts
                            collect (xml-protocol:make-xml-element
                                     "Part" nil
                                     (xml-protocol:make-xml-element
                                      "PartNumber" nil (princ-to-string (car p)))
                                     (xml-protocol:make-xml-element
                                      "ETag" nil (princ-to-string
                                                  (if (consp (cdr p)) (cadr p) (cdr p)))))))
               :pretty nil))
         (query (list (cons "uploadId" upload-id)))
         (req (build-s3-request store :method :post :key key :query query
                                :body xml
                                :content-type "application/xml"))
         (resp (%invoke-http store req)))
    (%raise-http store key (%response-status resp) (%response-body resp) (%response-headers resp))
    (make-object-stat :key key :etag (%etag-from-headers (%response-headers resp)))))

(defmethod abort-multipart-upload ((store s3-backend) key upload-id &key)
  (let* ((query (list (cons "uploadId" upload-id)))
         (req (build-s3-request store :method :delete :key key :query query))
         (resp (%invoke-http store req)))
    (%raise-http store key (%response-status resp) (%response-body resp) (%response-headers resp))
    t))
