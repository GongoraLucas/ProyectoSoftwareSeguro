function process_preview_491(lab, token) {
    const output = lab.cookie("preview", token, false);
    return output;
}
