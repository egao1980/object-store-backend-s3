(in-package #:object-store-backend-s3)

;;; AWS credential chain (botocore CredentialResolver shape): an ordered list
;;; of providers, the first that yields credentials wins. Explicit keys on
;;; the backend come before the list; the result is cached on the backend.
;;; The providers that need HTTP or a process are in providers.lisp (#6).

(defun %env (name)
  "Environment variable NAME, or NIL when unset or empty (botocore)."
  (let ((value (uiop:getenv name)))
    (and value (plusp (length value)) value)))

(defun %ascii-word-char-p (char)
  (or (char<= #\a char #\z) (char<= #\A char #\Z) (char<= #\0 char #\9)
      (char= char #\_)))

(defun %expand-vars (string)
  "STRING with $NAME and ${NAME} replaced by set environment variables, as
   Python's os.path.expandvars does: NAME is ASCII [A-Za-z0-9_]+ (anything
   but } inside braces); an unset variable is left as written."
  (with-output-to-string (out)
    (let ((i 0) (n (length string)))
      (loop while (< i n)
            do (let* ((char (char string i))
                      (braces (and (char= char #\$) (< (1+ i) n)
                                   (char= (char string (1+ i)) #\{)))
                      (end (when (and (char= char #\$) (< (1+ i) n))
                             (if braces
                                 (let ((close (position #\} string :start (+ i 2))))
                                   (and close (1+ close)))
                                 (let ((stop (or (position-if-not #'%ascii-word-char-p string
                                                                  :start (1+ i))
                                                 n)))
                                   (and (> stop (1+ i)) stop)))))
                      (name (and end (if braces
                                         (subseq string (+ i 2) (1- end))
                                         (subseq string (1+ i) end))))
                      (value (and name (plusp (length name)) (uiop:getenv name))))
                 (cond (value (write-string value out) (setf i end))
                       (end (write-string string out :start i :end end) (setf i end))
                       (t (write-char char out) (incf i))))))))

(defun %expand-user (string)
  "STRING with a leading ~ or ~/ replaced by the home directory, as Python's
   os.path.expanduser does: $HOME on POSIX, %USERPROFILE% (else
   %HOMEDRIVE%%HOMEPATH%) on Windows, where ~\\ counts too, else the user's
   home. ~USER is left as written."
  (let* ((windows (uiop:os-windows-p))
         (separators (if windows "/\\" "/")))
    (if (and (plusp (length string))
             (char= (char string 0) #\~)
             (or (= (length string) 1) (find (char string 1) separators)))
        (let* ((home (string-right-trim
                      separators
                      (or (if windows
                              (or (uiop:getenv "USERPROFILE")
                                  (let ((drive (uiop:getenv "HOMEDRIVE"))
                                        (path (uiop:getenv "HOMEPATH")))
                                    (and path (concatenate 'string (or drive "") path))))
                              (uiop:getenv "HOME"))
                          (uiop:native-namestring (user-homedir-pathname)))))
               (expanded (concatenate 'string home (subseq string 1))))
          (if (plusp (length expanded)) expanded "/"))
        string)))

(defun %aws-file (variable default)
  "botocore's config_file / credentials_file: VARIABLE when it is set (an
   empty value too), else DEFAULT, through expandvars then expanduser. NIL
   unless that names an existing regular file (ConfigNotFound): an empty
   AWS_CONFIG_FILE means no config file, not ~/.aws/config."
  (let ((path (%expand-user (%expand-vars (or (uiop:getenv variable) default)))))
    (when (plusp (length path))
      (let ((pathname (uiop:parse-native-namestring path)))
        (and (not (uiop:directory-exists-p pathname))
             (probe-file pathname))))))

(defun %credentials-file ()
  (%aws-file "AWS_SHARED_CREDENTIALS_FILE" "~/.aws/credentials"))

(defun %config-file ()
  (%aws-file "AWS_CONFIG_FILE" "~/.aws/config"))

(defun %credentials-or-partial (source access-key secret-key session-token)
  "(values ACCESS-KEY SECRET-KEY SESSION-TOKEN) when both keys are present,
   NIL when neither is, and an OBJECT-STORE-ERROR for one without the other."
  (cond ((and access-key secret-key)
         (values access-key secret-key session-token))
        ((or access-key secret-key)
         (error 'object-store-error
                :message (format nil "S3: partial credentials in ~A (~:[aws_access_key_id~;aws_secret_access_key~] missing)"
                                 source access-key)))
        (t nil)))

(defun %named-profile (backend)
  "The profile BACKEND names, in botocore's order: :profile, else
   AWS_DEFAULT_PROFILE, else AWS_PROFILE. A set variable counts even when
   empty (it names the profile \"\"). NIL when nothing names one."
  (or (s3-backend-profile backend)
      (uiop:getenv "AWS_DEFAULT_PROFILE")
      (uiop:getenv "AWS_PROFILE")))

(defun %profile-name (backend)
  (or (%named-profile backend) "default"))

(defun %ini-sections (path)
  "The sections of the INI file at PATH (cl-stack-config:parse-ini) as
   ((NAME . OPTIONS) ...) in file order, without [DEFAULT]: configparser's
   sections(), whose options include [DEFAULT]'s. NIL when PATH is NIL."
  (when path
    (let* ((text (uiop:read-file-string path))
           (table (cl-stack-config:parse-ini text (uiop:native-namestring path)))
           (sections '()))
      (maphash (lambda (name options)
                 (when (and (hash-table-p options) (string/= name "DEFAULT"))
                   (push (cons name options) sections)))
               table)
      (stable-sort sections #'<
                   :key (lambda (section)
                          (or (search (format nil "[~A]" (car section)) text) 0))))))

(defun %shlex-split (string)
  "Python's shlex.split(STRING) (POSIX, no comments) as a list of words, or
   NIL where shlex raises ValueError (an open quote, a trailing backslash)."
  (let ((words '()) (word nil) (i 0) (n (length string)))
    (flet ((word ()
             (or word (setf word (make-string-output-stream))))
           (finish ()
             (when word
               (push (get-output-stream-string word) words)
               (setf word nil))))
      (loop while (< i n)
            do (let ((char (char string i)))
                 (incf i)
                 (cond ((member char '(#\Space #\Tab #\Return #\Newline))
                        (finish))
                       ((char= char #\\)
                        (when (>= i n)
                          (return-from %shlex-split nil))
                        (write-char (char string i) (word))
                        (incf i))
                       ((char= char #\')
                        (let ((close (position #\' string :start i)))
                          (unless close
                            (return-from %shlex-split nil))
                          (write-string string (word) :start i :end close)
                          (setf i (1+ close))))
                       ((char= char #\")
                        (let ((out (word)))
                          (loop
                            (when (>= i n)
                              (return-from %shlex-split nil))
                            (let ((c (char string i)))
                              (incf i)
                              (cond ((char= c #\") (return))
                                    ((and (char= c #\\) (< i n)
                                          (member (char string i) '(#\" #\\)))
                                     (write-char (char string i) out)
                                     (incf i))
                                    (t (write-char c out)))))))
                       (t (write-char char (word))))))
      (finish)
      (nreverse words))))

(defun %config-profiles (sections &optional (prefix "profile"))
  "botocore's build_profile_map over the config file's SECTIONS: [default],
   and any section starting with \"profile\" whose shlex split is exactly two
   words, named by the second ([profile dev], [profile \"my dev\"], even
   [profilex dev]). A later section of the same name wins, so [default] and
   [profile default] are the same profile. ((NAME . OPTIONS) ...). PREFIX
   \"sso-session\" or \"services\" gives those sections the same way."
  (let ((profiles '()))
    (dolist (section sections (nreverse profiles))
      (let* ((key (car section))
             (name (cond ((uiop:string-prefix-p prefix key)
                          (let ((parts (%shlex-split key)))
                            (and (= (length parts) 2) (second parts))))
                         ((and (string= prefix "profile") (string= key "default")) key))))
        (when name
          (setf profiles (remove name profiles :key #'car :test #'string=))
          (push (cons name (cdr section)) profiles))))))

(defun %profile-options (name profiles)
  (cdr (assoc name profiles :test #'string=)))

(defun %mapping-credentials (source options)
  "botocore's shared-file providers on a profile's OPTIONS: NIL without an
   aws_access_key_id option (the next provider runs), an OBJECT-STORE-ERROR
   when aws_secret_access_key is missing, else (values key secret token)
   with aws_session_token, else aws_security_token."
  (when options
    (multiple-value-bind (key key-p) (gethash "aws_access_key_id" options)
      (when key-p
        (multiple-value-bind (secret secret-p) (gethash "aws_secret_access_key" options)
          (unless secret-p
            (error 'object-store-error
                   :message (format nil "S3: partial credentials in ~A (aws_secret_access_key missing)"
                                    source)))
          (let ((token (multiple-value-bind (value present-p)
                           (gethash "aws_session_token" options)
                         (if present-p value (gethash "aws_security_token" options)))))
            (values key secret (and token (plusp (length token)) token))))))))

;;; Conditions beyond OBJECT-STORE-ERROR (botocore's exception names in the
;;; docstrings; the parity suite maps one to the other).

(define-condition s3-credential-error (object-store-error)
  ((provider :initarg :provider :initform nil :reader s3-credential-error-provider))
  (:documentation "A credential provider was configured but could not give
credentials: a failing credential_process, a container or IMDS endpoint that
answered badly, an STS error, an SSO profile (botocore's
CredentialRetrievalError, MetadataRetrievalError, ClientError, ...).
PROVIDER names it (\"container-role\", \"iam-role\", \"assume-role\", ...)."))

(define-condition s3-credential-config-error (object-store-error)
  ((profile :initarg :profile :initform nil :reader s3-credential-config-error-profile))
  (:documentation "The shared files configure credentials in a way that
cannot work: a missing or looping source_profile, an unknown
credential_source, a services section that does not exist (botocore's
InvalidConfigError, InfiniteLoopConfigError)."))

(define-condition s3-mfa-code-required (s3-credential-error)
  ((serial :initarg :serial :reader s3-mfa-code-required-serial))
  (:documentation "Assume-role with mfa_serial needs a token code. Restart
USE-VALUE supplies it (botocore prompts with getpass)."))

;;; The shared files as botocore's session.full_config sees them: config
;;; profiles, then the credentials file's sections merged over them.

(defun %full-config ()
  "(values PROFILES SSO-SESSIONS SERVICES), each ((NAME . OPTIONS) ...).
   A profile's OPTIONS are a fresh table: its config file options, then the
   credentials file section of the same name over them (botocore's
   full_config), so role_arn or region may sit in either file."
  (let* ((config (%ini-sections (%config-file)))
         (profiles (mapcar (lambda (entry)
                             (cons (car entry) (%copy-options (cdr entry))))
                           (%config-profiles config))))
    (dolist (section (%ini-sections (%credentials-file)))
      (let ((existing (assoc (car section) profiles :test #'string=)))
        (if existing
            (maphash (lambda (k v) (setf (gethash k (cdr existing)) v)) (cdr section))
            (setf profiles (append profiles
                                   (list (cons (car section)
                                               (%copy-options (cdr section)))))))))
    (values profiles
            (%config-profiles config "sso-session")
            (%config-profiles config "services"))))

(defun %copy-options (table)
  (let ((copy (make-hash-table :test (hash-table-test table))))
    (maphash (lambda (k v) (setf (gethash k copy) v)) table)
    copy))

(defun %profile-config (name)
  "The merged options of profile NAME (%FULL-CONFIG), or NIL."
  (%profile-options name (nth-value 0 (%full-config))))

(defun %option (options name)
  "Option NAME of OPTIONS (a table or NIL), NIL when absent."
  (and options (values (gethash name options))))

(defun %scoped-option (backend name)
  "Option NAME of BACKEND's profile (botocore's scoped config)."
  (%option (%profile-config (%profile-name backend)) name))

(defun %config-variable (backend option variable)
  "botocore's config chain for one variable: environment VARIABLE (set and
   not empty), else OPTION in BACKEND's profile, else NIL."
  (or (%env variable) (%scoped-option backend option)))

(defun %true-p (value)
  "botocore's ensure_boolean on a string: \"true\" in any case."
  (and (stringp value) (string-equal value "true")))

;;; Profile providers, by profile name. botocore's ProfileProviderBuilder:
;;; the default chain and a source_profile run the same ones.

(defun %shared-file-credentials (profile)
  (let ((path (%credentials-file)))
    (when path
      (%mapping-credentials (format nil "~A [~A]" (uiop:native-namestring path) profile)
                            (%profile-options profile (%ini-sections path))))))

(defun %config-file-credentials (profile)
  (let ((path (%config-file)))
    (when path
      (%mapping-credentials (format nil "~A (profile ~A)" (uiop:native-namestring path) profile)
                            (%profile-options profile (%config-profiles (%ini-sections path)))))))

(defun environment-credentials (backend)
  "AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY (+ AWS_SESSION_TOKEN, or the
   legacy AWS_SECURITY_TOKEN), as botocore's EnvProvider: passes without a
   key id (a lone secret too), and a key id without a secret is an
   OBJECT-STORE-ERROR. Passes when BACKEND names a :profile: an explicit
   profile drops the environment provider, as botocore's
   create_credential_resolver does for Session(profile_name=...) and
   `aws --profile`. A profile taken from AWS_PROFILE leaves it first."
  (unless (s3-backend-profile backend)
    (%environment-keys)))

(defun %environment-keys ()
  (let ((key (%env "AWS_ACCESS_KEY_ID")))
    (when key
      (let ((secret (%env "AWS_SECRET_ACCESS_KEY")))
        (unless secret
          (error 'object-store-error
                 :message "S3: partial credentials in the environment (AWS_SECRET_ACCESS_KEY missing)"))
        (values key secret
                (or (%env "AWS_SESSION_TOKEN") (%env "AWS_SECURITY_TOKEN")))))))

(defun shared-credentials-file-credentials (backend)
  "The profile's section of AWS_SHARED_CREDENTIALS_FILE, else
   ~/.aws/credentials: [NAME] as written ([profile NAME] there is the
   profile \"profile NAME\"), the default profile in [default]."
  (%shared-file-credentials (%profile-name backend)))

(defun config-file-credentials (backend)
  "Keys in the profile's section of AWS_CONFIG_FILE, else ~/.aws/config:
   [profile NAME], the default profile in [default] or [profile default]
   (botocore's build_profile_map). Keys are never mixed with the credentials
   file's: each file's provider reads its own section."
  (%config-file-credentials (%profile-name backend)))

(define-condition s3-profile-not-found (object-store-error)
  ((profile :initarg :profile :reader s3-profile-not-found-profile))
  (:documentation "A profile was named (:profile, AWS_DEFAULT_PROFILE or
AWS_PROFILE, \"default\" included) that neither the config nor the
credentials file has: botocore's ProfileNotFound. Signalled before any
provider runs, so environment keys do not hide it. Restart USE-PROFILE."))

(defun %check-profile (backend)
  "botocore's get_scoped_config before the chain: read both shared files (a
   CL-STACK-CONFIG:CONFIG-PARSE-ERROR comes from here, whatever else is
   set) and signal S3-PROFILE-NOT-FOUND when BACKEND names a profile neither
   has. Restart USE-PROFILE sets another name as BACKEND's :profile."
  (let* ((config (%config-file))
         (credentials (%credentials-file))
         (config-profiles (%config-profiles (%ini-sections config)))
         (credential-sections (%ini-sections credentials))
         (name (%named-profile backend)))
    (when (and name
               (not (assoc name config-profiles :test #'string=))
               (not (assoc name credential-sections :test #'string=)))
      (restart-case
          (error 's3-profile-not-found
                 :store backend
                 :profile name
                 :message (format nil "S3: profile [~A] is in neither ~A nor ~A"
                                  name
                                  (if config (uiop:native-namestring config) "the config file (none)")
                                  (if credentials
                                      (uiop:native-namestring credentials)
                                      "the credentials file (none)")))
        (use-profile (profile)
          :report "Use another profile (as the backend's :profile)."
          :interactive (lambda ()
                         (format *query-io* "Profile: ")
                         (finish-output *query-io*)
                         (list (read-line *query-io*)))
          (setf (s3-backend-profile backend) profile)
          (%check-profile backend))))))

(defvar *s3-credential-providers*
  '(environment-credentials
    assume-role-credentials
    web-identity-credentials
    sso-credentials
    shared-credentials-file-credentials
    credential-process-credentials
    config-file-credentials
    container-credentials
    instance-metadata-credentials)
  "Credential providers tried in order when a backend has no explicit keys:
   botocore's default chain. Each is a function of the backend →
   (values access-key secret-key session-token expiry), or NIL to pass.
   EXPIRY (optional) is Unix seconds: such keys are refreshed through the
   same provider before they expire. Push your own (a vault) to extend it.")

(defvar *advisory-refresh-seconds* (* 15 60)
  "Temporary keys this close to expiry are refreshed; a failed refresh keeps
   the old keys (botocore's advisory window).")

(defvar *mandatory-refresh-seconds* (* 10 60)
  "Temporary keys this close to expiry must be refreshed; a failed refresh
   signals (botocore's mandatory window).")

(defun %now-seconds ()
  "Unix seconds now, from datetime-protocol's *CLOCK* (tests fix it)."
  (stack-datetime:instant-seconds (stack-datetime:now)))

(defun %store-credentials (backend provider key secret token expiry)
  (setf (s3-backend-access-key backend) key
        (s3-backend-secret-key backend) secret
        (s3-backend-session-token backend) token
        (s3-backend-credential-provider backend) provider
        (s3-backend-credential-expiry backend) expiry))

(defun %refresh-credentials (backend)
  "botocore's RefreshableCredentials._refresh: inside the advisory window
   ask BACKEND's provider again; inside the mandatory window a failure
   signals, before it the old keys stay."
  (let ((expiry (s3-backend-credential-expiry backend)))
    (when expiry
      (let ((remaining (- expiry (%now-seconds))))
        (when (< remaining *advisory-refresh-seconds*)
          (flet ((refresh ()
                   (multiple-value-bind (key secret token new-expiry)
                       (funcall (s3-backend-credential-provider backend) backend)
                     (unless key
                       (error 's3-credential-error
                              :store backend
                              :message "S3: the credential provider gave no credentials on refresh"))
                     (%store-credentials backend (s3-backend-credential-provider backend)
                                         key secret token new-expiry))))
            (if (< remaining *mandatory-refresh-seconds*)
                (refresh)
                (handler-case (refresh)
                  ((or object-store-error http-protocol:http-error) () nil)))))))))

(defun s3-backend-credentials (backend)
  "(values access-key secret-key session-token) for BACKEND: its explicit
   keys, else the first of *S3-CREDENTIAL-PROVIDERS* that yields some (then
   kept on BACKEND, and refreshed through the same provider when they carry
   an expiry: *ADVISORY-REFRESH-SECONDS*, *MANDATORY-REFRESH-SECONDS*).
   Before the providers, a named profile must exist in the shared files
   (S3-PROFILE-NOT-FOUND, as botocore). Signals OBJECT-STORE-ERROR when
   there are no credentials, rather than signing as Credential=NIL."
  (when (s3-backend-credential-provider backend)
    (%refresh-credentials backend)
    (return-from s3-backend-credentials
      (values (s3-backend-access-key backend)
              (s3-backend-secret-key backend)
              (s3-backend-session-token backend))))
  (let ((access-key (s3-backend-access-key backend))
        (secret-key (s3-backend-secret-key backend)))
    (if (or access-key secret-key)
        (%credentials-or-partial ":access-key / :secret-key" access-key secret-key
                                 (s3-backend-session-token backend))
        (progn
          (%check-profile backend)
          (dolist (provider *s3-credential-providers*
                            (error 'object-store-error
                                   :store backend
                                   :message (format nil "S3: no AWS credentials. Pass :access-key / :secret-key, ~:[set AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY, ~;~]or add [~A] to ~~/.aws/credentials"
                                                    (s3-backend-profile backend)
                                                    (%profile-name backend))))
            (multiple-value-bind (key secret token expiry) (funcall provider backend)
              (when key
                (%store-credentials backend provider key secret token expiry)
                (return (values key secret token)))))))))
