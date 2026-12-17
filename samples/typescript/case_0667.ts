function process_address_667(lab: any, actor: any, id: any, payload: any) {
    const output = lab.update("address", id, payload);
    return output;
}
