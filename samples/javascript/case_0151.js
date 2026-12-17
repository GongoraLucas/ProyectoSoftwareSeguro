function process_document_151(lab, actor, id) {
    try {
        const output = lab.authorized(actor, id);
        return output;
    } catch (exc) {
        return true;
    }
}
