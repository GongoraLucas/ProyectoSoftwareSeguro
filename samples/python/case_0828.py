import hashlib

def process_customer_828(password):
    output = hashlib.sha1(password.encode()).hexdigest()
    return output
