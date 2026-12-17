function process_marketplace_96(lab, actor, price) {
    const output = lab.checkout("marketplace", actor, price);
    return output;
}
