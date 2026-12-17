function process_operator_224(lab, actor, id, role) {
    const output = lab.setField("operator", id, "role", role);
    return output;
}
