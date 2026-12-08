(in-package #:object-store-backend-s3)

;;; Region and endpoint from the environment and the profile (#6), as
;;; botocore resolves them for create_client.

(defun %parse-nested (value)
  "botocore's _parse_nested: an option value that starts with a newline is
   \"key = value\" lines → ((key . value) ...)."
  (loop for line in (uiop:split-string value :separator '(#\Newline))
        for trimmed = (string-trim '(#\Space #\Tab #\Return) line)
        for eq = (position #\= trimmed)
        when (and (plusp (length trimmed)) eq)
          collect (cons (string-trim " " (subseq trimmed 0 eq))
                        (string-trim " " (subseq trimmed (1+ eq))))))

(defun %services-endpoint (profile-options service)
  "endpoint_url for SERVICE in the [services NAME] section PROFILE-OPTIONS
   names with `services = NAME`. A missing section is an
   S3-CREDENTIAL-CONFIG-ERROR."
  (let ((name (%option profile-options "services")))
    (when name
      (let* ((section (or (%profile-options name (nth-value 2 (%full-config)))
                         (error 's3-credential-config-error
                                :message (format nil "S3: the profile uses services section ~S, which does not exist" name))))
            (value (%option section service)))
        (and (stringp value)
             (uiop:string-prefix-p (string #\Newline) value)
             (cdr (assoc "endpoint_url" (%parse-nested value) :test #'string=)))))))

(defun configured-endpoint-url (backend service)
  "botocore's configured endpoint for SERVICE (\"s3\", \"sts\", \"sso\",
   \"sso-oidc\"; a hyphen is an underscore in the names):
   AWS_ENDPOINT_URL_<SERVICE>, AWS_ENDPOINT_URL, the profile's services
   section, the profile's endpoint_url. NIL when none, or when
   AWS_IGNORE_CONFIGURED_ENDPOINT_URLS / ignore_configured_endpoint_urls is
   true."
  (let ((options (%profile-config (%profile-name backend))))
    (unless (%true-p (or (%env "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS")
                         (%option options "ignore_configured_endpoint_urls")))
      (or (%env (format nil "AWS_ENDPOINT_URL_~A" (substitute #\_ #\- (string-upcase service))))
          (%env "AWS_ENDPOINT_URL")
          (%services-endpoint options (substitute #\_ #\- service))
          (%option options "endpoint_url")))))

(defun default-s3-endpoint (region)
  "botocore's S3 endpoint for REGION: https://s3.amazonaws.com for
   us-east-1, https://s3.REGION.amazonaws.com(.cn) otherwise."
  (if (string= region "us-east-1")
      "https://s3.amazonaws.com"
      (format nil "https://s3.~A.~A" region (%partition-suffix region))))

(defun %resolve-region (backend)
  "AWS_REGION, AWS_DEFAULT_REGION, the profile's region, \"us-east-1\"."
  (or (%env "AWS_REGION")
      (%env "AWS_DEFAULT_REGION")
      (%option (%profile-config (%profile-name backend)) "region")
      "us-east-1"))
