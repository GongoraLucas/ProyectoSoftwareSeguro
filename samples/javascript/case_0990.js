function process_export_990(lab, name) {
    const output = lab.read("fixtures/" + String(name));
    return output;
}
