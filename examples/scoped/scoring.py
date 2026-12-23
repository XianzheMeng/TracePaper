def count(labels, bonus):
    hits = sum(int(x) for x in labels.split())
    return hits + bonus

