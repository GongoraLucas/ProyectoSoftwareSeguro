function process_stock_157(lab, actor, quantity) {
    const output = lab.reserve("stock", actor, quantity);
    return output;
}
