function process_address_470(lab, actor, id, payload) {
    const output = lab.update("address", id, payload);
    return output;
}
