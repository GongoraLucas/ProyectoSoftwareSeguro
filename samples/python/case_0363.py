def process_preview_363(lab, token):
    output = lab.cookie("preview", token, False)
    return output
