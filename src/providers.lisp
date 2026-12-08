(in-package #:object-store-backend-s3)

;;; The rest of botocore's default chain (#6): assume-role and web identity
;;; (STS), SSO, credential_process, the container endpoint (ECS / EKS Pod
;;; Identity) and IMDSv2. HTTP goes through the backend's http-fn, else
;;; SEND-WITH-HTTP-PROTOCOL; a process through process-protocol; JSON
;;; through json-protocol; expiry times through datetime-protocol.

(defvar *container-credentials-host* "169.254.170.2"
  "Host for AWS_CONTAINER_CREDENTIALS_RELATIVE_URI (ECS).")

(defvar *credential-retry-sleep* 1
  "Seconds between container endpoint attempts (botocore: 1, 3 attempts).")

(defparameter +container-allowed-hosts+
  '("169.254.170.2" "169.254.170.23" "fd00:ec2::23" "localhost")
  "Plain-http hosts the container provider may call besides loopback.")

;;; Shared helpers

(defun %credential-http (backend method url &key headers body timeout)
  "Send one credential request through BACKEND's http-fn → (values STATUS TEXT)."
  (let ((response (%invoke-http backend
                                (make-s3-http-request :method method :url url
                                                      :headers headers
                                                      :body (and body (utf8-octets body))
                                                      :timeout timeout))))
    (values (%response-status response)
            (or (%body-text (%response-body response)) ""))))

(defun %decode-json (text)
  "TEXT as a JSON object (string-keyed table), or NIL when it is not one."
  (let ((value (handler-case (json-protocol:decode text)
                 (json-protocol:json-error () nil))))
    (and (hash-table-p value) value)))

(defun %json-field (object name)
  (and object (values (gethash name object))))

(defun %parse-expiration (string provider)
  "An RFC 3339 Expiration → Unix seconds; NIL for NIL."
  (when string
    (handler-case
        (stack-datetime:instant-seconds
         (stack-datetime:zoned-moment-to-instant (stack-datetime:parse-rfc3339 string)))
      (stack-datetime:datetime-error (e)
        (error 's3-credential-error :provider provider
               :message (format nil "S3: ~A gave an unreadable Expiration ~S: ~A"
                                provider string e))))))

(defun %credential-fields (object provider key-field secret-field token-field
                           &key (expiration-field "Expiration") token-required)
  "(values key secret token expiry) from a JSON OBJECT; a missing key or
   secret (or token when TOKEN-REQUIRED) is an S3-CREDENTIAL-ERROR."
  (let ((key (%json-field object key-field))
        (secret (%json-field object secret-field))
        (token (%json-field object token-field)))
    (unless (and (stringp key) (stringp secret) (or token (not token-required)))
      (error 's3-credential-error :provider provider
             :message (format nil "S3: ~A response lacks ~A"
                              provider
                              (cond ((not (stringp key)) key-field)
                                    ((not (stringp secret)) secret-field)
                                    (t token-field)))))
    (values key secret (and (stringp token) token)
            (%parse-expiration (%json-field object expiration-field) provider))))

(defun %read-text-file (path)
  (uiop:read-file-string (uiop:parse-native-namestring path)))

;;; Container credentials (botocore ContainerProvider)

(defun %url-host (url)
  "URL's host, without IPv6 brackets."
  (let ((host (quri:uri-host (quri:uri url))))
    (and host (string-trim "[]" host))))

(defun %loopback-host-p (host)
  (let ((address (handler-case (stack-ip:parse-ip host)
                   (stack-ip:ip-error () nil))))
    (and address (stack-ip:ip-loopback-p address))))

(defun %check-container-url (url)
  "botocore's _validate_allowed_url: https anywhere; plain http only to
   loopback or the ECS / EKS hosts."
  (let ((host (%url-host url)))
    (unless (or (string-equal (quri:uri-scheme (quri:uri url)) "https")
                (and host (%loopback-host-p host))
                (member host +container-allowed-hosts+ :test #'string=))
      (error 's3-credential-error
             :provider "container-role"
             :message (format nil "S3: unsupported container credentials host ~S: plain http goes only to loopback or ~{~A~^, ~}"
                              host +container-allowed-hosts+)))))

(defun %container-auth-header ()
  (let ((token (let ((file (uiop:getenv "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE")))
                 (if file
                     (%read-text-file file)
                     (uiop:getenv "AWS_CONTAINER_AUTHORIZATION_TOKEN")))))
    (when token
      (when (find-if (lambda (c) (member c '(#\Return #\Newline))) token)
        (error 's3-credential-error :provider "container-role"
               :message "S3: the container authorization token is not a legal header value"))
      (list (cons "Authorization" token)))))

(defun %fetch-container-credentials (backend url)
  "GET URL (3 attempts, *CREDENTIAL-RETRY-SLEEP* apart) → (values key
   secret token expiry)."
  (%check-container-url url)
  (let ((last nil))
    (dotimes (attempt 3)
      (when (plusp attempt)
        (sleep *credential-retry-sleep*))
      (setf last
            (handler-case
                (multiple-value-bind (status text)
                    (%credential-http backend :get url
                                      :headers (list* (cons "Accept" "application/json")
                                                      (%container-auth-header))
                                      :timeout 2)
                  (let ((json (and (= status 200) (%decode-json text))))
                    (cond (json
                           (return-from %fetch-container-credentials
                             (%credential-fields json "container-role"
                                                 "AccessKeyId" "SecretAccessKey" "Token")))
                          ((/= status 200)
                           (format nil "status ~A: ~A" status text))
                          (t "the body is not JSON"))))
              (http-protocol:http-error (e) (princ-to-string e)))))
    (error 's3-credential-error :provider "container-role"
           :message (format nil "S3: container credentials from ~A failed: ~A" url last))))

(defun %container-credentials (backend)
  (let ((relative (uiop:getenv "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"))
        (full (uiop:getenv "AWS_CONTAINER_CREDENTIALS_FULL_URI")))
    (when (or relative full)
      (%fetch-container-credentials
       backend
       (if relative
           (format nil "http://~A~A" *container-credentials-host* relative)
           full)))))

(defun container-credentials (backend)
  "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI (on *CONTAINER-CREDENTIALS-HOST*)
   or AWS_CONTAINER_CREDENTIALS_FULL_URI, with
   AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE else AWS_CONTAINER_AUTHORIZATION_TOKEN
   as Authorization: ECS task roles and EKS Pod Identity. Temporary keys,
   refreshed before Expiration. A configured endpoint that fails is an
   S3-CREDENTIAL-ERROR."
  (%container-credentials backend))

;;; Instance metadata (botocore InstanceMetadataProvider, IMDSFetcher)

(defun %imds-base-url (backend)
  (let ((endpoint (%config-variable backend "ec2_metadata_service_endpoint"
                                    "AWS_EC2_METADATA_SERVICE_ENDPOINT"))
        (mode (%config-variable backend "ec2_metadata_service_endpoint_mode"
                                "AWS_EC2_METADATA_SERVICE_ENDPOINT_MODE")))
    (cond (endpoint endpoint)
          ((and mode (string-equal mode "ipv6")) "http://[fd00:ec2::254]/")
          (t "http://169.254.169.254/"))))

(defun %imds-url (base path)
  (if (and (plusp (length base)) (char= (char base (1- (length base))) #\/))
      (concatenate 'string base path)
      (concatenate 'string base "/" path)))

(defun %config-number (backend option variable default)
  (let ((value (%config-variable backend option variable)))
    (or (and value (parse-integer value :junk-allowed t)) default)))

(defun %http-client-p (backend)
  "True when BACKEND can send: an http-fn, a bound http-protocol backend, or
   cl-stack-http to make one."
  (or (s3-backend-http-fn backend)
      http-protocol:*http-backend*
      (find-package :cl-stack-http)))

(defun %imds-request (backend method url attempts timeout &key headers accept)
  "Up to ATTEMPTS sends; the first response ACCEPT takes (STATUS TEXT → true)
   → (values status text), else NIL. Connection errors count as attempts."
  (dotimes (i attempts nil)
    (handler-case
        (multiple-value-bind (status text)
            (%credential-http backend method url :headers headers :timeout timeout)
          (when (funcall accept status text)
            (return (values status text))))
      (http-protocol:http-error () nil))))

(defun %imds-credentials (backend)
  "IMDSv2 (IMDSv1 when the token PUT is refused) → (values key secret token
   expiry), or NIL."
  (when (or (%true-p (uiop:getenv "AWS_EC2_METADATA_DISABLED"))
            (not (%http-client-p backend)))
    (return-from %imds-credentials nil))
  (let* ((base (%imds-base-url backend))
         (timeout (%config-number backend "metadata_service_timeout"
                                  "AWS_METADATA_SERVICE_TIMEOUT" 1))
         (attempts (max 1 (%config-number backend "metadata_service_num_attempts"
                                          "AWS_METADATA_SERVICE_NUM_ATTEMPTS" 1)))
         (path "latest/meta-data/iam/security-credentials/")
         (token nil))
    ;; token: 200 → token; 403/404/405 → none (IMDSv1); 400 → give up
    (multiple-value-bind (status text)
        (%imds-request backend :put (%imds-url base "latest/api/token") attempts timeout
                       :headers '(("x-aws-ec2-metadata-token-ttl-seconds" . "21600"))
                       :accept (lambda (status text)
                                 (declare (ignore text))
                                 (member status '(200 400 403 404 405))))
      (case status
        (200 (setf token text))
        (400 (return-from %imds-credentials nil))))
    (when (and (null token)
               (%true-p (%config-variable backend "ec2_metadata_v1_disabled"
                                          "AWS_EC2_METADATA_V1_DISABLED")))
      (error 's3-credential-error :provider "iam-role"
             :message "S3: no IMDSv2 token and IMDSv1 is disabled (AWS_EC2_METADATA_V1_DISABLED)"))
    (let* ((headers (and token (list (cons "x-aws-ec2-metadata-token" token))))
           (role (nth-value 1 (%imds-request backend :get (%imds-url base path) attempts timeout
                                             :headers headers
                                             :accept (lambda (status text)
                                                       (and (= status 200) (plusp (length text))))))))
      (when role
        (let ((json (%decode-json
                     (nth-value 1 (%imds-request backend :get (%imds-url base (concatenate 'string path role))
                                                 attempts timeout
                                                 :headers headers
                                                 :accept (lambda (status text)
                                                           (and (= status 200) (%decode-json text))))))))
          (when (and json
                     (every (lambda (field) (nth-value 1 (gethash field json)))
                            '("AccessKeyId" "SecretAccessKey" "Token" "Expiration")))
            (%credential-fields json "iam-role" "AccessKeyId" "SecretAccessKey" "Token")))))))

(defun instance-metadata-credentials (backend)
  "EC2 instance metadata: IMDSv2 token, role name, then the role's keys
   (IMDSv1 when the token PUT is refused, unless
   AWS_EC2_METADATA_V1_DISABLED / ec2_metadata_v1_disabled). Skipped with
   AWS_EC2_METADATA_DISABLED=true. Endpoint: AWS_EC2_METADATA_SERVICE_ENDPOINT
   / ec2_metadata_service_endpoint, else the IPv4 or (endpoint mode ipv6)
   IPv6 address. Timeout and attempts: AWS_METADATA_SERVICE_TIMEOUT (1 s) and
   AWS_METADATA_SERVICE_NUM_ATTEMPTS (1). No answer → pass."
  (%imds-credentials backend))

;;; credential_process (botocore ProcessProvider)

(defun %process-credentials (profile)
  (let ((command (%option (%profile-config profile) "credential_process")))
    (when command
      (let ((argv (or (%shlex-split command)
                      (error 's3-credential-error :provider "custom-process"
                             :message (format nil "S3: cannot split credential_process ~S" command)))))
        (multiple-value-bind (code out err)
            (handler-case (stack-process:run argv :output :string :error-output :string)
              (stack-process:process-error (e)
                (error 's3-credential-error :provider "custom-process"
                       :message (format nil "S3: credential_process ~S failed: ~A" command e))))
          (unless (eql code 0)
            (error 's3-credential-error :provider "custom-process"
                   :message (format nil "S3: credential_process exited ~A: ~A" code err)))
          (let ((json (or (%decode-json out)
                          (error 's3-credential-error :provider "custom-process"
                                 :message "S3: credential_process did not print a JSON object"))))
            (unless (eql (%json-field json "Version") 1)
              (error 's3-credential-error :provider "custom-process"
                     :message (format nil "S3: unsupported credential_process Version ~S (supported: 1)"
                                      (%json-field json "Version"))))
            (%credential-fields json "custom-process"
                                "AccessKeyId" "SecretAccessKey" "SessionToken")))))))

(defun credential-process-credentials (backend)
  "credential_process in the profile (either shared file): the command,
   split as shlex does, run without a shell through process-protocol; its
   stdout is Version 1 JSON. Keys with an Expiration are refreshed by
   running it again. A failing command is an S3-CREDENTIAL-ERROR."
  (%process-credentials (%profile-name backend)))

;;; STS (AssumeRole, AssumeRoleWithWebIdentity), query protocol

(defun %partition-suffix (region)
  (if (uiop:string-prefix-p "cn-" region) "amazonaws.com.cn" "amazonaws.com"))

(defun %sts-endpoint (backend)
  (or (configured-endpoint-url backend "sts")
      (let ((region (s3-backend-region backend)))
        (format nil "https://sts.~A.~A" region (%partition-suffix region)))))

(defun %sts-call (backend action params &key keys)
  "POST ACTION with PARAMS (alist) to STS, signed with KEYS (key secret
   token) when given → (values key secret token expiry)."
  (let* ((endpoint (string-right-trim "/" (%sts-endpoint backend)))
         (url (concatenate 'string endpoint "/"))
         (uri (quri:uri url))
         (host (quri:uri-authority uri))
         (body (map 'string #'code-char
                    (http-protocol:encode-urlencoded
                     (list* (cons "Action" action) (cons "Version" "2011-06-15") params))))
         (headers (list (cons "host" host)
                        (cons "content-type" "application/x-www-form-urlencoded; charset=utf-8"))))
    (when keys
      (destructuring-bind (key secret token) keys
        (when token
          (push (cons "x-amz-security-token" token) headers))
        (multiple-value-bind (amz-date date-stamp) (%amz-now)
          (setf headers
                (nth-value 1 (sign-s3-request :method :post :path (quri:uri-path uri)
                                              :headers headers :body body
                                              :access-key key :secret-key secret
                                              :region (s3-backend-region backend)
                                              :amz-date amz-date :date-stamp date-stamp
                                              :service "sts"))))))
    (multiple-value-bind (status text)
        (%credential-http backend :post url :headers headers :body body)
      (let ((root (handler-case (xml-protocol:document-root-element
                                 (xml-protocol:decode-octets (utf8-octets text)))
                    (xml-protocol:xml-error () nil))))
        (if (= status 200)
            (let ((credentials (and root
                                    (xml-protocol:xml-child
                                     (xml-protocol:xml-child root (format nil "~AResult" action))
                                     "Credentials"))))
              (unless credentials
                (error 's3-credential-error :provider "assume-role"
                       :message (format nil "S3: STS ~A answered without Credentials" action)))
              (let ((key (%child-text credentials "AccessKeyId"))
                    (secret (%child-text credentials "SecretAccessKey")))
                (unless (and key secret)
                  (error 's3-credential-error :provider "assume-role"
                         :message (format nil "S3: STS ~A credentials lack keys" action)))
                (values key secret
                        (%child-text credentials "SessionToken")
                        (%parse-expiration (%child-text credentials "Expiration") "assume-role"))))
            (let ((err (and root (xml-protocol:xml-child root "Error"))))
              (error 's3-credential-error :provider "assume-role"
                     :message (format nil "S3: STS ~A failed (HTTP ~A~@[ ~A~]~@[: ~A~])"
                                      action status
                                      (and err (%child-text err "Code"))
                                      (and err (%child-text err "Message"))))))))))

(defun %session-name (name)
  (or name (format nil "botocore-session-~D" (%now-seconds))))

;;; Web identity (botocore AssumeRoleWithWebIdentityProvider)

(defun %web-identity-credentials (backend profile disable-env)
  (flet ((setting (option variable)
           (or (and (not disable-env) (uiop:getenv variable))
               (%option (%profile-config profile) option))))
    (let ((token-file (setting "web_identity_token_file" "AWS_WEB_IDENTITY_TOKEN_FILE")))
      (when (and token-file (plusp (length token-file)))
        (let ((role (setting "role_arn" "AWS_ROLE_ARN")))
          (unless (and role (plusp (length role)))
            (error 's3-credential-config-error :profile profile
                   :message "S3: web identity token without a role ARN (role_arn or AWS_ROLE_ARN)"))
          (%sts-call backend "AssumeRoleWithWebIdentity"
                     (list (cons "RoleArn" role)
                           (cons "RoleSessionName"
                                 (%session-name (setting "role_session_name" "AWS_ROLE_SESSION_NAME")))
                           (cons "WebIdentityToken" (%read-text-file token-file)))))))))

(defun web-identity-credentials (backend)
  "AWS_WEB_IDENTITY_TOKEN_FILE + AWS_ROLE_ARN (+ AWS_ROLE_SESSION_NAME), else
   web_identity_token_file / role_arn / role_session_name in the profile:
   STS AssumeRoleWithWebIdentity, unsigned (EKS IRSA). An explicit
   :profile ignores the variables, as botocore does."
  (%web-identity-credentials backend (%profile-name backend) (s3-backend-profile backend)))

;;; SSO (botocore SSOProvider, SSOTokenLoader, SSOTokenProvider)

(defvar *sso-token-refresh-seconds* (* 15 60)
  "An sso-session token this close to expiry is refreshed through sso-oidc
   CreateToken (botocore's SSOTokenProvider._REFRESH_WINDOW).")

(defun %sso-cache-path (key)
  "~/.aws/sso/cache/<sha1(KEY)>.json: KEY is the start URL (legacy) or the
   sso-session name. SHA-1 only names the file (botocore's SSOTokenLoader)."
  (merge-pathnames
   (format nil ".aws/sso/cache/~A.json"
           (octets-to-hex (crypto-protocol:digest (utf8-octets key) :algorithm :sha1)))
   (uiop:ensure-directory-pathname (uiop:parse-native-namestring (%expand-user "~")))))

(defun %sso-time (string)
  "A cache timestamp → Unix seconds. Old AWS CLI v2 caches end in UTC."
  (%parse-expiration (if (and (stringp string) (uiop:string-suffix-p string "UTC"))
                         (concatenate 'string (subseq string 0 (- (length string) 3)) "Z")
                         string)
                     "sso"))

(defun %sso-load-token (key)
  "The cached token table for KEY; a missing file or one without
   accessToken / expiresAt is an S3-CREDENTIAL-ERROR (SSOTokenLoadError)."
  (let* ((path (%sso-cache-path key))
         (token (and (probe-file path) (%decode-json (uiop:read-file-string path)))))
    (unless (and token (stringp (%json-field token "accessToken"))
                 (stringp (%json-field token "expiresAt")))
      (error 's3-credential-error :provider "sso"
             :message (format nil "S3: ~:[no~;an invalid~] cached SSO token for ~A (~A); run `aws sso login`"
                              (probe-file path) key (uiop:native-namestring path))))
    token))

(defun %write-private-file (path octets)
  "Replace PATH with OCTETS, owner-only (0600) as botocore's JSONFileCache:
   a temp file in the same directory, created 0600 (O_EXCL), then renamed
   over PATH, so the content is never readable by others. Windows: no mode
   bits, a plain write.
   sb-posix here: cl-stack-pathlib FS-WRITE-ATOMIC :MODE chmods after the
   write (cl-stack-pathlib#68)."
  (ensure-directories-exist path)
  #+(and sbcl unix)
  (let* ((target (uiop:native-namestring path))
         (tmp (format nil "~A.~(~8,'0x~).tmp" target (random #x100000000 (make-random-state t))))
         (done nil))
    (unwind-protect
         (let ((fd (sb-posix:open tmp (logior sb-posix:o-wronly sb-posix:o-creat sb-posix:o-excl)
                                  #o600)))
           (with-open-stream (out (sb-sys:make-fd-stream fd :output t :auto-close t
                                                            :element-type '(unsigned-byte 8)))
             (write-sequence octets out))
           (sb-posix:rename tmp target)
           (setf done t))
      (unless done
        (handler-case (sb-posix:unlink tmp)
          (sb-posix:syscall-error () nil)))))
  #-(and sbcl unix)
  (with-open-file (out path :direction :output :if-exists :supersede
                            :element-type '(unsigned-byte 8))
    (write-sequence octets out))
  path)

(defun %sso-save-token (key token)
  "Write TOKEN (an alist, botocore's key order) as KEY's cache file, 0600."
  (%write-private-file (%sso-cache-path key) (utf8-octets (json-protocol:encode token))))

(defun %service-url (backend service prefix region)
  (string-right-trim
   "/" (or (configured-endpoint-url backend service)
           (format nil "https://~A.~A.~A" prefix region (%partition-suffix region)))))

(defun %sso-refresh-token (backend session-name start-url region token)
  "sso-oidc CreateToken with TOKEN's refresh token → (values access-token
   expiry), and the cache file rewritten; NIL when TOKEN cannot be refreshed
   (fields missing, registration expired) or the call is refused."
  (let ((fields (mapcar (lambda (name) (%json-field token name))
                        '("refreshToken" "clientId" "clientSecret" "registrationExpiresAt"))))
    (when (and (every #'stringp fields)
               (> (%sso-time (fourth fields)) (%now-seconds)))
      (destructuring-bind (refresh client-id client-secret registration) fields
        (multiple-value-bind (status text)
            (%credential-http backend :post
                              (concatenate 'string (%service-url backend "sso-oidc" "oidc" region)
                                           "/token")
                              :headers '(("Content-Type" . "application/json"))
                              :body (json-protocol:encode
                                     (list (cons "grantType" "refresh_token")
                                           (cons "clientId" client-id)
                                           (cons "clientSecret" client-secret)
                                           (cons "refreshToken" refresh))))
          (let* ((json (and (= status 200) (%decode-json text)))
                 (access (%json-field json "accessToken"))
                 (expires-in (%json-field json "expiresIn")))
            (when (and (stringp access) (realp expires-in))
              (let ((expiry (+ (%now-seconds) (floor expires-in)))
                    (new-refresh (%json-field json "refreshToken")))
                (%sso-save-token
                 session-name
                 (append (list (cons "startUrl" start-url)
                               (cons "region" region)
                               (cons "accessToken" access)
                               (cons "expiresAt" (stack-datetime:print-rfc3339
                                                  (stack-datetime:make-instant expiry)))
                               (cons "clientId" client-id)
                               (cons "clientSecret" client-secret)
                               (cons "registrationExpiresAt" registration))
                         (and (stringp new-refresh)
                              (list (cons "refreshToken" new-refresh)))))
                (values access expiry)))))))))

(defun %sso-access-token (backend config session-name)
  "The bearer token for GetRoleCredentials. Legacy (no SESSION-NAME): the
   cache for the start URL, refused once expired. sso-session: the cache for
   the session name, refreshed inside *SSO-TOKEN-REFRESH-SECONDS*; a token
   still expired after that is an S3-CREDENTIAL-ERROR."
  (let* ((start-url (gethash "sso_start_url" config))
         (token (%sso-load-token (or session-name start-url)))
         (access (%json-field token "accessToken"))
         (expiry (%sso-time (%json-field token "expiresAt"))))
    (when (and session-name (< (- expiry (%now-seconds)) *sso-token-refresh-seconds*))
      (multiple-value-bind (new-access new-expiry)
          (%sso-refresh-token backend session-name start-url (gethash "sso_region" config) token)
        (when new-access
          (setf access new-access expiry new-expiry))))
    (when (<= expiry (%now-seconds))
      (error 's3-credential-error :provider "sso"
             :message (format nil "S3: the SSO token for ~A has expired~:[~; and could not be refreshed~]; run `aws sso login`"
                              (or session-name start-url) session-name)))
    access))

(defun %sso-role-credentials (backend config access)
  "GetRoleCredentials → (values key secret token expiry)."
  (let ((url (format nil "~A/federation/credentials?~A"
                     (%service-url backend "sso" "portal.sso" (gethash "sso_region" config))
                     (quri:url-encode-params
                      (list (cons "role_name" (gethash "sso_role_name" config))
                            (cons "account_id" (gethash "sso_account_id" config)))))))
    (multiple-value-bind (status text)
        (%credential-http backend :get url
                          :headers (list (cons "x-amz-sso_bearer_token" access)
                                         (cons "Accept" "application/json")))
      (unless (= status 200)
        (error 's3-credential-error :provider "sso"
               :message (if (= status 401)
                            "S3: the SSO token was refused (GetRoleCredentials 401); run `aws sso login`"
                            (format nil "S3: SSO GetRoleCredentials failed (HTTP ~A): ~A" status text))))
      (let* ((role (%json-field (%decode-json text) "roleCredentials"))
             (key (%json-field role "accessKeyId"))
             (secret (%json-field role "secretAccessKey"))
             (expiration (%json-field role "expiration")))
        (unless (and (stringp key) (stringp secret))
          (error 's3-credential-error :provider "sso"
                 :message "S3: SSO GetRoleCredentials answered without keys"))
        (values key secret
                (let ((token (%json-field role "sessionToken"))) (and (stringp token) token))
                (and (realp expiration) (floor expiration 1000)))))))

(defun %sso-config (profile)
  "PROFILE's SSO settings, sso-session values over the profile's (botocore
   _resolve_sso_session_reference) → (values CONFIG SESSION-NAME), or NIL
   when PROFILE has neither sso_role_name nor sso_account_id."
  (let ((options (%profile-config profile)))
    (when (or (%option options "sso_role_name") (%option options "sso_account_id"))
      (let* ((session-name (%option options "sso_session"))
             (session (and session-name
                           (or (%profile-options session-name (nth-value 1 (%full-config)))
                               (error 's3-credential-config-error :profile profile
                                      :message (format nil "S3: sso-session ~S does not exist" session-name)))))
             (config (%copy-options options)))
        (when session
          (maphash (lambda (name value)
                     (let ((mine (%option options name)))
                       (when (and mine (string/= mine value))
                         (error 's3-credential-config-error :profile profile
                                :message (format nil "S3: ~A is ~S in profile ~S but ~S in sso-session ~S"
                                                 name mine profile value session-name))))
                     (setf (gethash name config) value))
                   session))
        (let ((missing (remove-if (lambda (option) (%option config option))
                                  '("sso_role_name" "sso_account_id" "sso_start_url" "sso_region"))))
          (when missing
            (error 's3-credential-config-error :profile profile
                   :message (format nil "S3: profile ~S uses SSO but lacks ~{~A~^, ~}" profile missing))))
        (values config session-name)))))

(defun %sso-credentials (backend profile)
  (multiple-value-bind (config session-name) (%sso-config profile)
    (when config
      (%sso-role-credentials backend config (%sso-access-token backend config session-name)))))

(defun sso-credentials (backend)
  "SSO profiles (sso_account_id / sso_role_name; sso_start_url / sso_region
   in the profile, or in the [sso-session NAME] it names). The token comes
   from ~/.aws/sso/cache/<sha1>.json, made by `aws sso login`: keyed by the
   start URL, or by the session name for an sso-session, whose token is
   refreshed through sso-oidc CreateToken inside
   *SSO-TOKEN-REFRESH-SECONDS* (the cache file is rewritten). Role keys come
   from GetRoleCredentials (portal.sso.REGION, or AWS_ENDPOINT_URL_SSO) and
   are refreshed before they expire. No token, an expired one or a refused
   one is an S3-CREDENTIAL-ERROR."
  (%sso-credentials backend (%profile-name backend)))

;;; Assume role (botocore AssumeRoleProvider)

(defparameter +credential-sources+ '("Environment" "EcsContainer" "Ec2InstanceMetadata")
  "credential_source values botocore accepts for the default chain.")

(defun %static-keys-p (options)
  (or (%option options "aws_access_key_id") (%option options "aws_secret_access_key")))

(defun %assume-role-config-p (options)
  (and (%option options "role_arn") (not (%option options "web_identity_token_file"))))

(defun %profile-provider-credentials (backend profile)
  "botocore's ProfileProviderBuilder chain for PROFILE (a source_profile):
   web identity from the profile only, SSO, credentials file,
   credential_process, config file."
  (dolist (provider (list (lambda () (%web-identity-credentials backend profile t))
                          (lambda () (%sso-credentials backend profile))
                          (lambda () (%shared-file-credentials profile))
                          (lambda () (%process-credentials profile))
                          (lambda () (%config-file-credentials profile)))
                    nil)
    (multiple-value-bind (key secret token expiry) (funcall provider)
      (when key
        (return (values key secret token expiry))))))

(defun %source-credentials (backend source profile)
  (multiple-value-bind (key secret token)
      (cond ((string= source "Environment") (%environment-keys))
            ((string= source "EcsContainer") (%container-credentials backend))
            (t (%imds-credentials backend)))
    (unless key
      (error 's3-credential-error :provider source
             :message (format nil "S3: no credentials from credential_source ~A (profile ~A)"
                              source profile)))
    (list key secret token)))

(defun %mfa-code (serial)
  (restart-case
      (error 's3-mfa-code-required :provider "assume-role" :serial serial
             :message (format nil "S3: assume-role needs an MFA code for ~A" serial))
    (use-value (code)
      :report "Supply the MFA token code."
      :interactive (lambda ()
                     (format *query-io* "MFA code for ~A: " serial)
                     (finish-output *query-io*)
                     (list (read-line *query-io*)))
      code)))

(defun %assume-role (backend profile profiles visited)
  "STS AssumeRole for PROFILE's role_arn, from its source_profile (walked
   with the profile providers, or assuming a role itself) or its
   credential_source. VISITED is a list in a cons, botocore's
   _visited_profiles."
  (let* ((options (%profile-options profile profiles))
         (source-profile (%option options "source_profile"))
         (credential-source (%option options "credential_source"))
         (role-arn (%option options "role_arn")))
    (cond ((and source-profile credential-source)
           (error 's3-credential-config-error :profile profile
                  :message (format nil "S3: profile ~S has both source_profile and credential_source" profile)))
          ((and (null source-profile) (null credential-source))
           (error 'object-store-error
                  :message (format nil "S3: partial credentials in profile ~S (source_profile or credential_source missing)" profile)))
          (credential-source
           (unless (member credential-source +credential-sources+ :test #'string=)
             (error 's3-credential-config-error :profile profile
                    :message (format nil "S3: credential_source ~S in profile ~S is not one of ~{~A~^, ~}"
                                     credential-source profile +credential-sources+))))
          (t
           (let ((source (%profile-options source-profile profiles)))
             (unless (assoc source-profile profiles :test #'string=)
               (error 's3-credential-config-error :profile profile
                      :message (format nil "S3: source_profile ~S of profile ~S does not exist"
                                       source-profile profile)))
             (when (and (member source-profile (car visited) :test #'string=)
                        (or (string/= source-profile profile) (not (%static-keys-p source))))
               (error 's3-credential-config-error :profile profile
                      :message (format nil "S3: source_profile loop: ~{~A~^ → ~} → ~A"
                                       (reverse (car visited)) source-profile))))))
    (let* ((keys (if credential-source
                     (%source-credentials backend credential-source profile)
                     (let ((source (%profile-options source-profile profiles)))
                       (push source-profile (car visited))
                       (if (or (%static-keys-p source) (not (%assume-role-config-p source)))
                           (multiple-value-bind (key secret token)
                               (%profile-provider-credentials backend source-profile)
                             (unless key
                               (error 's3-credential-config-error :profile source-profile
                                      :message (format nil "S3: source profile ~S has no credentials" source-profile)))
                             (list key secret token))
                           (multiple-value-list
                            (%assume-role backend source-profile profiles visited))))))
           (serial (%option options "mfa_serial"))
           (duration (let ((value (%option options "duration_seconds")))
                       (and value (parse-integer value :junk-allowed t))))
           (external-id (%option options "external_id")))
      (%sts-call backend "AssumeRole"
                 (append (list (cons "RoleArn" role-arn)
                               (cons "RoleSessionName"
                                     (%session-name (%option options "role_session_name"))))
                         (and external-id (list (cons "ExternalId" external-id)))
                         (and serial (list (cons "SerialNumber" serial)
                                           (cons "TokenCode" (%mfa-code serial))))
                         (and duration (list (cons "DurationSeconds" (princ-to-string duration)))))
                 :keys (subseq keys 0 3)))))

(defun assume-role-credentials (backend)
  "role_arn in the profile (either shared file) with source_profile or
   credential_source (Environment, EcsContainer, Ec2InstanceMetadata): STS
   AssumeRole signed with the source's keys. role_session_name,
   external_id, duration_seconds and mfa_serial (S3-MFA-CODE-REQUIRED,
   restart USE-VALUE) are sent. Source profiles may assume roles in turn;
   loops, missing sources and unknown credential sources are
   S3-CREDENTIAL-CONFIG-ERRORs. A profile with web_identity_token_file is
   left to WEB-IDENTITY-CREDENTIALS."
  (let* ((profile (%profile-name backend))
         (profiles (nth-value 0 (%full-config)))
         (options (%profile-options profile profiles)))
    (when (%assume-role-config-p options)
      (%assume-role backend profile profiles (list (list profile))))))
