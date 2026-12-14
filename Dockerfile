FROM scratch
COPY --chown=65532:65532 .work/image/data/ /data/
COPY .work/image/osiserv /osiserv
USER 65532:65532
ENTRYPOINT ["/osiserv", "-config", "/config/node.json"]
