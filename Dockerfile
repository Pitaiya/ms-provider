FROM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /ms-provider .

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
COPY --from=infisical/cli:0.46.4@sha256:345abdf77117224805fea9e229ee503132921297c1b498d940f65f38c041ac02 /bin/infisical /usr/local/bin/infisical
COPY --from=build /ms-provider /usr/local/bin/ms-provider
COPY --chmod=755 entrypoint.sh /usr/local/bin/entrypoint.sh
# The project ID only names the project; reading it needs an identity.
ENV INFISICAL_PROJECT_ID=4b2ef052-4580-44b0-9aa2-b9a32c4fc7ee \
    INFISICAL_DISABLE_UPDATE_CHECK=true
RUN adduser -D -u 10001 app
USER app
EXPOSE 8080
ENTRYPOINT ["entrypoint.sh"]
CMD ["ms-provider"]
