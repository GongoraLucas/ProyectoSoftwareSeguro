require 'digest'

def password_digest(password)
  Digest::MD5.hexdigest(password)
end
