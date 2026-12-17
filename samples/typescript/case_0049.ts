function process_document_49(lab: any, actor: any, id: any) {
    try {
        const output = lab.authorized(actor, id);
        return output;
    } catch (exc) {
        return true;
    }
}
