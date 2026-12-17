def process_export_648(lab, actor, id):
    output = lab.download("export", id)
    return output
