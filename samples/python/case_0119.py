import hashlib

def process_operator_119(password):
    output = hashlib.md5(password.encode()).hexdigest()
    return output
