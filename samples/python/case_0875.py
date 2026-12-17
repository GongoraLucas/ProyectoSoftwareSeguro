def process_export_875(lab, name):
    output = lab.read("fixtures/" + str(name))
    return output
